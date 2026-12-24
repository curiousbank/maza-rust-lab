#!/usr/bin/python3 -ISB
import os
import runpy
import sys
import time
import unittest
from pathlib import Path

if os.getuid() == 0 or os.geteuid() != os.getuid():
    sys.exit("Run as a normal user.")
os.umask(0o077)

solo = runpy.run_path(str(Path(__file__).with_name("zap")))
chain = solo["NETWORK"]
pb = solo["protocol"].pb_address(b"\x39" * 32, test=False)


class SoloTest(unittest.TestCase):
    def setUp(self):
        self.tip = "b" * 64
        self.state = dict(chain="zap", chainid=chain["chainid"], parentheight=chain["parent"]["height"],
                          parenthash=chain["parent"]["hash"], initialblockdownload=False,
                          mediantime=int(time.time())-60, bestblockhash=self.tip,
                          blocks=4511000, headers=4511000)
        self.peer = dict(version=70015, inbound=False, addr="a"*56+".onion",
                         lastrecv=int(time.time()), synced_headers=4511000)
        self.script = "5220" + "39"*32
        self.calls = []
        self.mined = ["c"*64]

    def call(self, method, *args):
        self.calls.append((method, args))
        if method == "getblockhash":
            return {0: chain["genesis"], 4510630: chain["parent"]["hash"],
                    4510631: chain["first_child"]["hash"], 4511001: "c"*64}[args[0]]
        if method == "getblock":
            return dict(previousblockhash=self.tip, height=4511001,
                        tx=[dict(vin=[dict(coinbase="00")],
                                 vout=[dict(value=1, scriptPubKey=dict(hex=self.script))])])
        return {"getblockchaininfo": self.state, "getpeerinfo": [self.peer],
                "validateaddress": dict(isvalid=True, scriptPubKey=self.script, pb_address=pb),
                "generatetoaddress": self.mined}[method]

    def test_network(self):
        solo["verify_chain"](self.call)
        for key in ("chain", "chainid", "parenthash", "parentheight"):
            original = self.state[key]
            self.state[key] = "other"
            self.assertRaises(ValueError, solo["verify_chain"], self.call)
            self.state[key] = original

    def test_peer(self):
        self.assertEqual((4511000,self.tip), solo["ready_tip"](self.call))
        for target, key, value in [(self.peer,"inbound",True), (self.peer,"lastrecv",0),
                                   (self.peer,"addr","127.0.0.1"), (self.peer,"synced_headers",0),
                                   (self.state,"mediantime",0), (self.state,"headers",4511001),
                                   (self.state,"initialblockdownload",True)]:
            original = target[key]
            target[key] = value
            self.assertRaises(ValueError, solo["ready_tip"], self.call)
            target[key] = original

    def test_bad_destination(self):
        for other in ("pbt"+pb[2:], pb[:-1]+"!", "pb", "zap1"):
            self.assertRaises(ValueError, solo["payout"], other, self.call)
        self.assertEqual([], self.calls)
        self.script = "00"
        self.assertRaises(ValueError, solo["payout"], pb, self.call)

    def test_one_batch_per_tip_check(self):
        address, script = solo["payout"](pb, self.call)
        self.assertEqual("c"*64, solo["batch"](self.call, address, script, 4511000, self.tip))
        self.assertIn(("generatetoaddress", (1, address, 1024, self.tip)), self.calls)
        self.assertRaises(ValueError, solo["batch"], self.call, address, "00", 4511000, self.tip)
        self.mined = []
        self.calls.clear()
        self.assertIsNone(solo["batch"](self.call, address, script, 4511000, self.tip))
        self.assertEqual(1,len(self.calls))


if __name__ == "__main__":
    if "--native" in sys.argv:
        actual = solo["rpc"]("getblockchaininfo")
        if actual["chainid"] != chain["chainid"] or solo["rpc"]("getblockhash", 0) != chain["genesis"]:
            sys.exit("Node is on the wrong chain")
        solo["payout"](pb, solo["rpc"])
        print("Native chain, genesis and receiving script match.")
        try:
            solo["verify_chain"](solo["rpc"])
        except ValueError as error:
            if "Sync through" in str(error):
                print("Pre-fork mining correctly refused.")
                sys.exit(0)
            raise
        sys.exit("Expected the isolated empty chain.")
    unittest.main()
