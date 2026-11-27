# Lotus V2 DNS seeder

`lotus-seeder` crawls Lotus V2 peers and serves their IP addresses over
authoritative DNS. It uses the node's `p2p-v2` WebSocket transport and checks
the selected network's genesis under its signing ChainID before requesting
peer addresses. DNS answers require a reliable, verified peer with full
network service, a routable IPv4 or IPv6 address, and the network's default
P2P port. Raw DNS records carry no port.

## Build

Build it from the same commit and network configuration as `lotusd`.
The V2 Linux release build includes `out/src/lotus-seeder` alongside
`lotusd` and `lotus-cli`.

```sh
cmake -S . -B out -G Ninja \
  -DBUILD_SEEDER=ON -DBUILD_CHRONIK=ON -DCHRONIK_IMPLEMENTATION=native \
  -DCHRONIK_NATIVE_MDBX=ON -DBUILD_CHRONIK_PLUGINS=OFF
cmake --build out --target lotus-seeder lotusd lotus-cli
```

## Bootstrap and verify

Before the first seed has records, connect seed nodes explicitly with
`lotusd -testnet -addnode=<peer>` or `-seednode=<peer>`. To initialize the
crawler, supply one or more numeric endpoints with `-seedpeer`. The crawler
continues to discover peers via the selected chain's configured DNS seeds
or the supplied `-overridednsseed`.

For an isolated regtest check, first start a fresh V2 daemon and mine one
block. Run the crawler from a dedicated writable directory, with the path
to the binary and the peer's ordinary WebSocket P2P port.

```sh
/path/to/lotus-seeder -regtest -seedpeer=127.0.0.1:12605 \
  -address=::1 -port=15353 -threads=1 -dnsthreads=1 -dumpinterval=1 \
  -host=seed.example.test -ns=ns.example.test -mbox=hostmaster.example.test
dig @::1 -p 15353 seed.example.test A
dig @::1 -p 15353 seed.example.test AAAA
```

The crawler writes `lotus-seeder-<RPC genesis hash>-<signing ChainID>.dat`,
`.dump`, and `.stats` in its working directory. The dump should show a
successful crawl for the explicit loopback peer. Its A and AAAA answers
should be empty. Use `cmake --build out --target check-seeder` for the
positive eligibility check and `p2p_v2_seeder.py` for this loopback check.

## Operate a seed

Use separate work directories, seed peers, and DNS zones for testnet and
mainnet. Start the testnet instance with `-testnet` and leave the chain flag
unset for mainnet. For example, behind a private resolver or UDP port
forwarder:

```sh
/path/to/lotus-seeder -testnet -seedpeer=<seed-ip> \
  -address=:: -port=15353 -host=seed.example.test \
  -ns=ns.example.test -mbox=hostmaster.example.test
```

The nameserver answers UDP DNS. Port 53 can be forwarded to an
unprivileged listener. The `-mbox` value uses dots in place of the
email address's `@` separator in the SOA record.

Before public delegation or compiling in a seed, verify A and AAAA
answers from outside the seed host. Start a fresh node of the same network
with `-overridednsseed=<seed-host>` and no manually supplied peers to verify
that it connects over V2 WebSockets. For a freshly bootstrapped node, the
answers are used at that chain's default P2P port. Seed candidates must
run the ratified genesis and signing ChainID. Record the source pin and
repeat this check after a network profile change.
