Lotus
=====

Lotus is a peer-to-peer electronic cash network. Lotusd is the full node;
wallet keys remain in the local node. Synchronization can take time.

Setup
-----
Extract the ZIP archive, or install using the Windows installer. Open a
terminal in the directory containing lotusd.exe and lotus-cli.exe (bin
in the ZIP, daemon in the installer).

For a testnet preview, start the node:

    .\lotusd.exe -testnet

In another terminal in the same directory, get the local wallet URL:

    .\lotus-cli.exe -testnet getwalletpwaurl

Open the returned URL in your browser. It is a private local access link;
do not share it or expose the node RPC port to the internet. Testnet XPI
has no monetary value. The embedded browser wallet replaces the old Qt
desktop wallet. For commands and options, use lotusd.exe -help and
lotus-cli.exe -help.

More information: https://lotus.net/downloads
