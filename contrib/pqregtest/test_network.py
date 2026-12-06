"""Exercise a new, disposable native chain, including refusal of a foreign coinbase."""
from pathlib import Path
import os, tempfile, json, subprocess
import argparse
from demo import PrivateNode
from protocol import GENESIS, h, h2, u32
from segwit_addr import encode

parser=argparse.ArgumentParser(description=__doc__)
parser.add_argument("--daemon", type=Path, required=True)
parser.add_argument("--cli", type=Path, required=True)
args=parser.parse_args()
exe=str(args.daemon.resolve(strict=True))
cli=str(args.cli.resolve(strict=True))
name="zapcpu"
other="zaqcpu"
os.umask(0o077)
with tempfile.TemporaryDirectory() as t:
    d=Path(t)
    node=PrivateNode(exe,d)
    node.start()
    try:
        assert node.rpc('getblockhash',0)==GENESIS
        addr=encode(name,0,h(b'\x6a'))
        assert node.rpc('validateaddress',addr)['isvalid']
        assert not node.rpc('validateaddress',encode(other,0,h(b'\x6a')))['isvalid']
        u=['-'+name,'-datadir='+str(node.data),'-rpcport='+str(node.port)]
        assert subprocess.check_output([cli,*u,'-named','getblockhash','height=0'],text=True).strip()==GENESIS
        for bad in [[],['-testnet'],['-'+other],['-'+name,'-'+other],['-'+name,'-regtest']]:
            assert subprocess.run([cli,*bad,'-datadir='+str(node.data),'getblockcount'],capture_output=True,timeout=4).returncode
        assert subprocess.run([cli,*u,'-rpcconnect=127.0.0.1','getblockcount'],capture_output=True).returncode
        tip=node.rpc('generatetoaddress',1,addr)[0]
        block=bytes.fromhex(node.rpc('getblock',tip,0))
        assert block[80]==1
        coinbase=block[81:]
        decoded=node.rpc('decoderawtransaction',coinbase.hex())
        cbid=decoded['txid']
        prefix=b'\x51\x06'+name.encode()
        assert bytes.fromhex(decoded['vin'][0]['coinbase']).startswith(prefix)
        assert coinbase.count(prefix)==1
        changed=coinbase.replace(prefix,b'\x51\x06'+other.encode())
        merkle=bytes.fromhex(node.rpc('decoderawtransaction',changed.hex())['txid'])[::-1]
        header=block[:36]+merkle+block[68:76]
        nonce=next(n for n in range(10000) if int(node.rpc('getcpuheaderhash',(header+u32(n)).hex()),16)<=0x3ffff<<232)
        assert node.rpc('submitblock',(header+u32(nonce)+b'\x01'+changed).hex())=='bad-cb-height'
        assert node.rpc('getbestblockhash')==tip
        print(json.dumps(dict(network=name,genesis=GENESIS,reward_txid=cbid,foreign_address_rejected=True,
                              foreign_reward_rejected=True,cli_selectors_checked=True)))
    finally:
        node.stop()
