#!/usr/bin/env python3
"""
Educational Blockchain node with:
 - Pluggable consensus (PoW, PoS, placeholders for DPoS/Raft/HotStuff)
 - Persistence (SQLite)
 - HTTP API (Flask) for transactions, mining, peers, chain
 - Simple peer-to-peer broadcasting (HTTP POST to peers)

Run multiple nodes by launching on different ports and adding peers:
  PYTHONPATH=. PORT=5001 python blockchain_network_persistence_api.py --miner alice --consensus pow
  python blockchain_network_persistence_api.py --port 5002 --miner bob --consensus pos --peer http://localhost:5001

Notes:
 - This is still educational: no heavy crypto, signatures are HMAC with shared keys.
 - For demo, validators are pre-configured; persistence stores chain and validators in SQLite.
"""

import argparse
import json
import sqlite3
import threading
import time
import hashlib
import hmac
import secrets
import random
import requests
from dataclasses import dataclass, asdict, field
from typing import List, Dict, Any, Optional, Protocol
from flask import Flask, request, jsonify
from flask_cors import CORS

# -----------------------------
# Utilities / Crypto (toy)
# -----------------------------

def sha256d(data: bytes) -> str:
    return hashlib.sha256(hashlib.sha256(data).digest()).hexdigest()

def merkle_root(items: List[str]) -> str:
    if not items:
        return sha256d(b"")
    layer = [sha256d(i.encode()) for i in items]
    while len(layer) > 1:
        nxt = []
        for i in range(0, len(layer), 2):
            left = layer[i]
            right = layer[i+1] if i+1 < len(layer) else left
            nxt.append(sha256d((left+right).encode()))
        layer = nxt
    return layer[0]

def hmac_sign(key: str, msg: str) -> str:
    return hmac.new(key.encode(), msg.encode(), hashlib.sha256).hexdigest()

def hmac_verify(key: str, msg: str, sig: str) -> bool:
    return hmac.compare_digest(hmac_sign(key, msg), sig)

# -----------------------------
# Data structures
# -----------------------------

@dataclass
class Block:
    index: int
    prev_hash: str
    timestamp: float
    txs: List[Dict[str, Any]]
    nonce: int = 0
    validator: Optional[str] = None
    signature: Optional[str] = None
    merkle: str = field(default="")
    hash: str = field(default="")

    def compute_hash(self) -> str:
        body = {
            "index": self.index,
            "prev_hash": self.prev_hash,
            "timestamp": round(self.timestamp, 6),
            "txs_root": self.merkle or merkle_root([json.dumps(t, sort_keys=True) for t in self.txs]),
            "nonce": self.nonce,
            "validator": self.validator,
            # NOTE: signature is intentionally NOT included in the signed hash
        }
        payload = json.dumps(body, sort_keys=True).encode()
        return sha256d(payload)

    def seal(self):
        self.merkle = self.merkle or merkle_root([json.dumps(t, sort_keys=True) for t in self.txs])
        # Only compute hash from the canonical base (no signature)
        self.hash = self.compute_hash()

    def to_dict(self) -> Dict[str, Any]:
        return {
            "index": self.index,
            "prev_hash": self.prev_hash,
            "timestamp": self.timestamp,
            "txs": self.txs,
            "nonce": self.nonce,
            "validator": self.validator,
            "signature": self.signature,
            "merkle": self.merkle,
            "hash": self.hash,
        }

    @staticmethod
    def from_dict(d: Dict[str, Any]) -> "Block":
        return Block(
            index=int(d["index"]),
            prev_hash=d["prev_hash"],
            timestamp=float(d["timestamp"]),
            txs=d["txs"],
            nonce=int(d.get("nonce", 0)),
            validator=d.get("validator"),
            signature=d.get("signature"),
            merkle=d.get("merkle", ""),
            hash=d.get("hash", ""),
        )

@dataclass
class Validator:
    id: str
    stake: int = 1
    shared_key: str = field(default_factory=lambda: secrets.token_hex(16))

    def to_dict(self):
        return {"id": self.id, "stake": self.stake, "shared_key": self.shared_key}

    @staticmethod
    def from_dict(d):
        return Validator(id=d["id"], stake=int(d.get("stake", 1)), shared_key=d.get("shared_key"))

# -----------------------------
# Consensus Strategy Interface
# -----------------------------

class Consensus(Protocol):
    name: str
    def propose_block(self, chain: "Blockchain", txs: List[Dict[str, Any]]) -> Block: ...
    def validate_block(self, chain: "Blockchain", block: Block) -> bool: ...

# -----------------------------
# Consensus Implementations
# -----------------------------

class PoWConsensus:
    def __init__(self, miner_id: str, difficulty: int = 4):
        self.name = f"PoW(d={difficulty})"
        self.miner_id = miner_id
        self.difficulty = difficulty

    def propose_block(self, chain, txs):
        idx = len(chain.blocks)
        prev = chain.blocks[-1].hash if chain.blocks else "GENESIS"
        b = Block(index=idx, prev_hash=prev, timestamp=time.time(), txs=txs, validator=self.miner_id)
        prefix = "0" * self.difficulty
        nonce = 0
        while True:
            b.nonce = nonce
            b.seal()
            if b.hash.startswith(prefix):
                key = chain.validators[self.miner_id].shared_key
                b.signature = hmac_sign(key, b.hash)  # sign the pre-signature hash
                # DO NOT reseal after signing
                return b
            nonce += 1

    def validate_block(self, chain, block):
        prefix = "0" * self.difficulty
        if not block.hash or not block.hash.startswith(prefix):
            return False
        if block.validator not in chain.validators:
            return False
        key = chain.validators[block.validator].shared_key
        return hmac_verify(key, block.hash, block.signature or "")

class PoSConsensus:
    def __init__(self, seed_salt: str = "pos-demo"):
        self.name = "PoS"
        self.seed_salt = seed_salt

    def _select_validator(self, chain, prev_hash: str) -> str:
        vals = list(chain.validators.values())
        weights = [v.stake for v in vals]
        seed = int(hashlib.sha256((prev_hash + self.seed_salt).encode()).hexdigest(), 16)
        rnd = random.Random(seed)
        total = sum(weights) or 1
        r = rnd.uniform(0, total)
        upto = 0
        for v, w in zip(vals, weights):
            if upto + w >= r:
                return v.id
            upto += w
        return vals[-1].id

    def propose_block(self, chain, txs):
        idx = len(chain.blocks)
        prev = chain.blocks[-1].hash if chain.blocks else "GENESIS"
        chosen = self._select_validator(chain, prev)
        b = Block(index=idx, prev_hash=prev, timestamp=time.time(), txs=txs, validator=chosen)
        b.seal()
        key = chain.validators[chosen].shared_key
        b.signature = hmac_sign(key, b.hash)
        return b

    def validate_block(self, chain, block):
        prev = chain.blocks[-1].hash if chain.blocks else "GENESIS"
        expected = self._select_validator(chain, prev)
        if block.validator != expected:
            return False
        key = chain.validators[block.validator].shared_key
        return hmac_verify(key, block.hash, block.signature or "")

# Placeholder simplified versions for DPoS, Raft, HotStuff (extend as needed)
class DPoSConsensus:
    def __init__(self, delegates: List[str]):
        self.name = "DPoS"
        self.delegates = delegates

    def propose_block(self, chain, txs):
        prev = chain.blocks[-1].hash if chain.blocks else "GENESIS"
        idx = len(chain.blocks)
        # round-robin delegate
        chosen = self.delegates[idx % len(self.delegates)]
        b = Block(index=idx, prev_hash=prev, timestamp=time.time(), txs=txs, validator=chosen)
        b.seal()
        key = chain.validators[chosen].shared_key
        b.signature = hmac_sign(key, b.hash)
        return b

    def validate_block(self, chain, block):
        if block.validator not in self.delegates:
            return False
        key = chain.validators[block.validator].shared_key
        return hmac_verify(key, block.hash, block.signature or "")

class RaftConsensus:
    def __init__(self, leader: str):
        self.name = "Raft"
        self.leader = leader

    def propose_block(self, chain, txs):
        # only leader proposes in this toy model
        idx = len(chain.blocks)
        prev = chain.blocks[-1].hash if chain.blocks else "GENESIS"
        b = Block(index=idx, prev_hash=prev, timestamp=time.time(), txs=txs, validator=self.leader)
        b.seal()
        key = chain.validators[self.leader].shared_key
        b.signature = hmac_sign(key, b.hash)
        return b

    def validate_block(self, chain, block):
        # in real raft, majority acceptance required; here we accept leader signed blocks
        if block.validator != self.leader:
            return False
        key = chain.validators[block.validator].shared_key
        return hmac_verify(key, block.hash, block.signature or "")

class HotStuffConsensus:
    def __init__(self, quorum_size: int):
        self.name = "HotStuff"
        self.quorum_size = quorum_size

    def propose_block(self, chain, txs):
        idx = len(chain.blocks)
        prev = chain.blocks[-1].hash if chain.blocks else "GENESIS"
        # pick a proposer deterministically
        vals = list(chain.validators.keys())
        proposer = vals[idx % len(vals)]
        b = Block(index=idx, prev_hash=prev, timestamp=time.time(), txs=txs, validator=proposer)
        b.seal()
        key = chain.validators[proposer].shared_key
        b.signature = hmac_sign(key, b.hash)
        return b

    def validate_block(self, chain, block):
        # simulate quorum: here we simply verify signature and pretend quorum reached
        if block.validator not in chain.validators:
            return False
        key = chain.validators[block.validator].shared_key
        return hmac_verify(key, block.hash, block.signature or "")

# -----------------------------
# Blockchain Core with persistence & networking
# -----------------------------

class Blockchain:
    def __init__(self, consensus: Consensus, validators: Dict[str, Validator], db_path: str = "chain.db"):
        self.blocks: List[Block] = []
        self.pending_txs: List[Dict[str, Any]] = []
        self.validators: Dict[str, Validator] = dict(validators)
        self.consensus: Consensus = consensus
        self.db_path = db_path
        self.peers: List[str] = []
        self._init_db()
        self._load_from_db()

    # ---- persistence ----
    def _init_db(self):
        conn = sqlite3.connect(self.db_path)
        c = conn.cursor()
        c.execute('''CREATE TABLE IF NOT EXISTS blocks (idx INTEGER PRIMARY KEY, block_json TEXT)''')
        c.execute('''CREATE TABLE IF NOT EXISTS validators (id TEXT PRIMARY KEY, val_json TEXT)''')
        c.execute('''CREATE TABLE IF NOT EXISTS meta (k TEXT PRIMARY KEY, v TEXT)''')
        conn.commit()
        conn.close()

    def _save_block(self, block: Block):
        conn = sqlite3.connect(self.db_path)
        c = conn.cursor()
        c.execute('REPLACE INTO blocks (idx, block_json) VALUES (?, ?)', (block.index, json.dumps(block.to_dict())))
        conn.commit()
        conn.close()

    def _save_validator(self, validator: Validator):
        conn = sqlite3.connect(self.db_path)
        c = conn.cursor()
        c.execute('REPLACE INTO validators (id, val_json) VALUES (?, ?)', (validator.id, json.dumps(validator.to_dict())))
        conn.commit()
        conn.close()

    def _load_from_db(self):
        conn = sqlite3.connect(self.db_path)
        c = conn.cursor()
        c.execute('SELECT id, val_json FROM validators')
        rows = c.fetchall()
        if rows:
            self.validators = {}
            for _id, val_json in rows:
                v = Validator.from_dict(json.loads(val_json))
                self.validators[_id] = v
        c.execute('SELECT idx, block_json FROM blocks ORDER BY idx ASC')
        rows = c.fetchall()
        if rows:
            self.blocks = []
            for idx, block_json in rows:
                b = Block.from_dict(json.loads(block_json))
                self.blocks.append(b)
        else:
            # create genesis if DB empty
            self.genesis()
        conn.close()

    def genesis(self):
        g = Block(index=0, prev_hash="0"*64, timestamp=time.time(), txs=[{"genesis": True}], validator="GENESIS")
        g.seal()
        # persist
        self.blocks = [g]
        self._save_block(g)

    # ---- transaction handling ----
    def add_tx(self, sender: str, recipient: str, amount: int) -> Dict[str, Any]:
        tx = {"from": sender, "to": recipient, "amount": int(amount), "ts": round(time.time(), 3)}
        self.pending_txs.append(tx)
        return tx

    def get_balance(self, who: str) -> int:
        bal = 0
        for b in self.blocks:
            for t in b.txs:
                if "from" in t and "to" in t and "amount" in t:
                    if t["from"] == who:
                        bal -= t["amount"]
                    if t["to"] == who:
                        bal += t["amount"]
        for t in self.pending_txs:
            if t.get("from") == who:
                bal -= t["amount"]
            if t.get("to") == who:
                bal += t["amount"]
        return bal

    # ---- consensus lifecycle ----
    def produce_block(self, max_txs: int = 2) -> Optional[Block]:
        if not self.pending_txs:
            return None
        txs = self.pending_txs[:max_txs]
        block = self.consensus.propose_block(self, txs)
        if self.add_block(block):
            # clear included
            self.pending_txs = self.pending_txs[max_txs:]
            # persist & broadcast
            self._save_block(block)
            return block
        return None

    def add_block(self, block: Block) -> bool:
        if not self.blocks:
            return False
        last = self.blocks[-1]
        if block.index != last.index + 1:
            return False
        if block.prev_hash != last.hash:
            return False
        if not block.hash:
            block.seal()
        if not self.consensus.validate_block(self, block):
            return False
        self.blocks.append(block)
        # persist block
        self._save_block(block)
        return True

    def switch_consensus(self, consensus: Consensus):
        self.consensus = consensus

    def is_valid_chain(self) -> bool:
        for i, b in enumerate(self.blocks):
            if i == 0:
                continue
            prev = self.blocks[i-1]
            if b.prev_hash != prev.hash:
                return False
            if b.compute_hash() != b.hash:
                return False
        return True

    def info(self) -> Dict[str, Any]:
        return {
            "height": len(self.blocks)-1,
            "consensus": getattr(self.consensus, "name", type(self.consensus).__name__),
            "validators": list(self.validators.keys()),
        }

    # ---- networking helpers ----
    def add_peer(self, peer_url: str):
        if peer_url not in self.peers:
            self.peers.append(peer_url)

    def broadcast_block(self, block: Block):
        # naive: POST /receive_block to all peers
        for p in list(self.peers):
            try:
                url = p.rstrip('/') + '/receive_block'
                resp = requests.post(url, json={"block": block.to_dict()}, timeout=3)
                # simple logging
                print(f"broadcast to {p}: {resp.status_code}")
            except Exception as e:
                print(f"failed broadcast to {p}: {e}")

# -----------------------------
# Flask API
# -----------------------------

app = Flask(__name__)
CORS(app)
NODE: Optional[Blockchain] = None
NODE_LOCK = threading.Lock()

@app.route('/tx', methods=['POST'])
def submit_tx():
    data = request.get_json() or {}
    sender = data.get('from')
    to = data.get('to')
    amount = data.get('amount')
    if not sender or not to or amount is None:
        return jsonify({"error": "from, to, amount required"}), 400
    with NODE_LOCK:
        tx = NODE.add_tx(sender, to, int(amount))
    return jsonify(tx), 201

@app.route('/mine', methods=['POST'])
def mine():
    max_txs = int(request.args.get('max_txs', 2))
    with NODE_LOCK:
        block = NODE.produce_block(max_txs=max_txs)
        if not block:
            return jsonify({"result": "no pending txs or failed"}), 400
        # broadcast
        threading.Thread(target=NODE.broadcast_block, args=(block,), daemon=True).start()
    return jsonify({"block": block.to_dict()}), 201

@app.route('/chain', methods=['GET'])
def get_chain():
    with NODE_LOCK:
        return jsonify({"blocks": [b.to_dict() for b in NODE.blocks], "pending": NODE.pending_txs, "info": NODE.info()})

@app.route('/peers', methods=['GET'])
def get_peers():
    return jsonify({"peers": NODE.peers})

@app.route('/add_peer', methods=['POST'])
def add_peer():
    data = request.get_json() or {}
    p = data.get('peer')
    if not p:
        return jsonify({"error": "peer url required"}), 400
    with NODE_LOCK:
        NODE.add_peer(p)
    return jsonify({"peers": NODE.peers}), 201

@app.route('/receive_block', methods=['POST'])
def receive_block():
    payload = request.get_json() or {}
    bdict = payload.get('block')
    if not bdict:
        return jsonify({"error": "block required"}), 400
    block = Block.from_dict(bdict)
    with NODE_LOCK:
        ok = NODE.add_block(block)
        if ok:
            return jsonify({"result": "added"}), 201
        else:
            return jsonify({"result": "rejected"}), 400

@app.route('/status', methods=['GET'])
def status():
    with NODE_LOCK:
        return jsonify(NODE.info())

@app.route('/switch_consensus', methods=['POST'])
def switch_consensus():
    data = request.get_json() or {}
    name = data.get('type')
    if not name:
        return jsonify({"error": "type required (pow/pos/dpos/raft/hotstuff)"}), 400
    with NODE_LOCK:
        if name.lower() == 'pow':
            NODE.switch_consensus(PoWConsensus(miner_id=data.get('miner', 'alice')))
        elif name.lower() == 'pos':
            NODE.switch_consensus(PoSConsensus())
        elif name.lower() == 'dpos':
            delegates = data.get('delegates', list(NODE.validators.keys()))
            NODE.switch_consensus(DPoSConsensus(delegates))
        elif name.lower() == 'raft':
            leader = data.get('leader', list(NODE.validators.keys())[0])
            NODE.switch_consensus(RaftConsensus(leader=leader))
        elif name.lower() == 'hotstuff':
            NODE.switch_consensus(HotStuffConsensus(quorum_size=int(data.get('quorum', 3))))
        else:
            return jsonify({"error": "unknown consensus"}), 400
    return jsonify({"consensus": NODE.info()['consensus']}), 200

# -----------------------------
# CLI / Node bootstrap
# -----------------------------

def bootstrap_node(port: int, miner: str, consensus_type: str, peer_urls: List[str], db_path: str):
    global NODE
    # default validators
    validators = {
        "alice": Validator(id="alice", stake=100),
        "bob": Validator(id="bob", stake=500),
        "carol": Validator(id="carol", stake=200),
        "dave": Validator(id="dave", stake=100),
    }

    # pick consensus
    if consensus_type.lower() == 'pow':
        consensus = PoWConsensus(miner_id=miner, difficulty=4)
    elif consensus_type.lower() == 'pos':
        consensus = PoSConsensus()
    elif consensus_type.lower() == 'dpos':
        consensus = DPoSConsensus(delegates=list(validators.keys()))
    elif consensus_type.lower() == 'raft':
        consensus = RaftConsensus(leader=miner)
    elif consensus_type.lower() == 'hotstuff':
        consensus = HotStuffConsensus(quorum_size=3)
    else:
        consensus = PoWConsensus(miner_id=miner)

    NODE = Blockchain(consensus, validators, db_path=db_path)
    for p in peer_urls:
        NODE.add_peer(p)
    print("Node started:", NODE.info())

    # run Flask
    app.run(host='0.0.0.0', port=port)

if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('--port', type=int, default=int(5001))
    parser.add_argument('--miner', type=str, default='alice')
    parser.add_argument('--consensus', type=str, default='pow')
    parser.add_argument('--peer', action='append', default=[], help='peer URL, can be multiple')
    parser.add_argument('--db', type=str, default='chain.db')
    args = parser.parse_args()

    bootstrap_node(port=args.port, miner=args.miner, consensus_type=args.consensus, peer_urls=args.peer, db_path=args.db)
