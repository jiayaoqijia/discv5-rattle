#!/bin/bash
# Tries the proved `discover` against the clients of a Kurtosis enclave:
#   tools/live.sh ENCLAVE FOLDER [SECONDS]
# For each client it starts one node of ours that knows only that client. Each runs in a
# container of its own on the enclave's network, so that each has its own address.
# Clients limit how many packets they take from one address. The containers end by
# themselves. IMAGE names their image. Any one will do, since `discover` is static. The
# numbers in docs/TESTS.md are with one that ethereum-package uses.
set -eu
enclave=$1 folder=$2 seconds=${3:-40}
root=$(cd "$(dirname "$0")/.." && pwd)
image=${IMAGE:-debian:stable-slim}
mkdir -p "$folder"
folder=$(cd "$folder" && pwd)
rm -f "$folder"/*.enr "$folder"/*.out "$folder"/*.log
cp -fL "$root/bazel-bin/bin/discover/discover" "$folder/discover"
cmp "$folder/discover" "$root/bazel-bin/bin/discover/discover.verdict"

network=kt-$enclave
# The first three numbers of the network's last addresses, for a network of 1,024
base=$(docker network inspect "$network" --format '{{(index .IPAM.Config 0).Subnet}}' |
  awk -F'[./]' '{print $1"."$2"."$3+3}')

for client in $(kurtosis enclave inspect "$enclave" | grep -oE ' cl-[0-9]+-[a-z]+-[a-z]+ '); do
  url=$(kurtosis port print "$enclave" "$client" http)
  curl -sf "$url/eth/v1/node/identity" |
    python3 -I -c 'import json, sys; print(json.load(sys.stdin)["data"]["enr"])' \
      > "$folder/$client.enr"
done

number=100
for file in "$folder"/*.enr; do
  number=$((number + 1))
  client=$(basename "$file" .enr)
  docker run --rm --name "discv5-own-$number" --network "$network" --ip "$base.$number" \
    -v "$folder:/live:ro" --entrypoint /live/discover "$image" \
    --listen "$base.$number:9000" --seconds "$seconds" "$(cat "$file")" \
    > "$folder/$client.out" 2> "$folder/$client.log" &
done
wait
python3 -I "$root/tools/count_live.py" "$folder"
