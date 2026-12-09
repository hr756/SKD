# SKD
Secure Key Distribution in NoC against Hardware Trojan-based Eavesdropping Attacks
## 1. Get the Source

```bash
git clone https://github.com/gem5/gem5.git
cd gem5
git checkout f5c5a6e
```

## 2. build
docker run --rm \
  -v $(pwd):$(pwd) \
  -w $(pwd) \
  -u $UID:$GID \
  ghcr.io/gem5/ubuntu-24.04_all-dependencies \
  scons build/Garnet_standalone/gem5.opt -j48

## 3. run
docker run --rm \
      -v "$(pwd):$(pwd)" \
      -w "$(pwd)" \
      -u "$(id -u):$(id -g)" \
      ghcr.io/gem5/ubuntu-24.04_all-dependencies:latest \
      ./build/Garnet_standalone/gem5.opt \
      configs/example/garnet_synth_traffic.py \
      --network=garnet \
      --topology=Mesh_XY \
      --routing-algorithm=1 \
      --num-cpus=16 \
      --num-dirs=16 \
      --mesh-rows=4 \
      --sys-clock=200MHz \
      --ruby-clock=200MHz \
      --synthetic=uniform_random \
      --injectionrate=0.2 \
      --secure-link-experiment \
      --secure-link-method="1" \
      --sim-cycles=100000 
