"""Tests for the blockchain functions of ``owned``, against a fake ``Web3``.

No Ethereum node is needed: the fake records the transaction that would be
signed and sent, and serves blocks for the verifier to scan.
"""

from types import SimpleNamespace

import pytest

import owned

FROM = "0x" + "ab" * 20


class _FakeEth:
    def __init__(self, blocks=()):
        self.sent = []
        self.estimated = []
        self.gas_price = 7
        self.chain_id = 1337
        self.blocks = list(blocks)
        self.block_number = len(self.blocks) - 1
        self.account = SimpleNamespace(sign_transaction=self._sign)

    def get_transaction_count(self, address):
        return 3

    def estimate_gas(self, tx):
        self.estimated.append(dict(tx))
        return 23_456

    def _sign(self, tx, private_key):
        self.sent.append(dict(tx))
        return SimpleNamespace(raw_transaction=b"raw")

    def send_raw_transaction(self, raw):
        return b"txhash"

    def wait_for_transaction_receipt(self, tx_hash):
        return {"status": 1, "transactionHash": tx_hash}

    def get_block(self, number, full_transactions=False):
        return self.blocks[number]


def _fake_web3(eth):
    class FakeWeb3:
        HTTPProvider = staticmethod(lambda uri: uri)

        def __init__(self, provider):
            self.eth = eth

        def is_connected(self):
            return True

        @staticmethod
        def to_hex(text):
            return "0x" + text.encode("utf-8").hex()

    return FakeWeb3


def test_post_is_a_self_send_with_estimated_gas(monkeypatch):
    eth = _FakeEth()
    monkeypatch.setattr(owned, "Web3", _fake_web3(eth))
    receipt = owned.post_hash_to_blockchain("ab" * 32, from_address=FROM, private_key="k")
    (tx,) = eth.sent
    assert tx["to"] == FROM and tx["value"] == 0
    assert tx["gas"] == 23_456
    assert tx["data"] == "0x" + ("ab" * 32).encode("utf-8").hex()
    assert receipt["status"] == 1


def test_post_keeps_an_explicit_gas_limit(monkeypatch):
    eth = _FakeEth()
    monkeypatch.setattr(owned, "Web3", _fake_web3(eth))
    owned.post_hash_to_blockchain("x", from_address=FROM, private_key="k", gas=50_000)
    assert eth.sent[0]["gas"] == 50_000
    assert eth.estimated == []


def test_post_requires_a_signer(monkeypatch):
    monkeypatch.setattr(owned, "Web3", _fake_web3(_FakeEth()))
    with pytest.raises(ValueError):
        owned.post_hash_to_blockchain("x")


def test_verify_finds_the_posted_hash(monkeypatch):
    target = "cd" * 32

    class Tx(dict):
        hash = b"\x01\x02"

    blocks = [
        SimpleNamespace(transactions=[Tx(input=b"other", **{"from": FROM, "to": FROM})]),
        SimpleNamespace(
            transactions=[Tx(input=target.encode("utf-8"), **{"from": FROM, "to": FROM})]
        ),
    ]
    monkeypatch.setattr(owned, "Web3", _fake_web3(_FakeEth(blocks)))
    (match,) = owned.verify_hash_on_blockchain(target)
    assert match["blockNumber"] == 1
    assert match["transactionHash"] == "0102"

