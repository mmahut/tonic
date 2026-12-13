# Tonic

Tonic is a pure-Elixir Cardano node implementation running on the Erlang VM (BEAM) vibe coded over weekends.

Don't run this unless you know what you are doing.

<p align="right">
  <img src="docs/assets/tonic.png" alt="Tonic logo" width="180">
</p>

## Requirements

 * 2 vCPUs
 * 16GB of memory for mainnet
   * 4GB for preview and preprod
 * 60GB of storage for mainnet
   * 10GB of storage for preview and preprod

## Download

Download the latest Linux `amd64` or `arm64` release from [GitHub Releases](https://github.com/mmahut/tonic/releases/latest):

```bash
tar -xzf tonic-*-linux-amd64.tar.gz
./tonic-*/bin/tonic help
```

## From Source

```bash
git clone https://github.com/mmahut/tonic.git
cd tonic
make help
```
