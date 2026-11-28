# Checking the packet model against Linux

The `datapath` executable lists the next moves a packet can make at one interface. The Lean theorem [mem_nextStates_iff](../../TDN/Models/DeviceDatapath.lean#L40) proves that each listed move is allowed and that every allowed move appears in the list.

The executable requires a `headers` object with the IPsec and Layer 2 tunnel hop limits. Every transit route then decrements the visible IP hop limit. A configuration with `headers: null` remains available for abstract proofs and JSON normalization; executable packet processing rejects that configuration.

Build the executable from the repository root.

```sh
lake build datapath
lake exe datapath --example
```

## Check a captured Ethernet delivery

The [saved Linux recording](../../data/snapshots/msc-2026-11-27T045545Z-vlan0-datapath/capture.json) follows one untagged Ethernet frame through two sites. The capture contains interface settings and independently recorded frames. [import_vlan0.py](import_vlan0.py) reads the settings and constructs the Lean input. [compare_vlan0.py](compare_vlan0.py) compares the executable's results with the frames recorded at the interfaces and checks that the `replay` command returns the same final state. From the repository root, run

```sh
capture=data/snapshots/msc-2026-11-27T045545Z-vlan0-datapath
python3 tests/datapath/compare_vlan0.py "$capture"
.lake/build/bin/datapath replay < "$capture/execution.json"
lake build TDN.Deployments.SnapshotFreshVlan0Delivery
```

The [deployment proof](../../TDN/Deployments/SnapshotFreshVlan0Delivery.lean) checks a complete modeled execution from the source to the delivered frame. The comparison with the Linux capture separately checks the visible packet fields at each recorded interface.

## Check individual packet operations

[linux_reference.py](linux_reference.py) records which routes Linux selects and whether UDP test datagrams arrive. [tunnel_reference.py](tunnel_reference.py) records IPsec, MACsec, L2TP and bridge-filter behavior. Run each collector as root on a Linux test machine with network namespaces and the relevant kernel modules. Save the JSON output and give both files to the local executable through the comparison script.

```sh
python3 tests/datapath/compare_linux.py linux-reference.json --tunnels tunnel-reference.json
```

The `replay` command accepts `{"input": <configuration and initial state>, "path": [["receive", 0], ...]}` and returns all final states admitted by the path. An impossible path returns `[]`. `replay_is_execution` proves that every returned state has an execution in `DeviceDatapath.lts`.
