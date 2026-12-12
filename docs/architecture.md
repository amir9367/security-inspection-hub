# Centralized Security Inspection Hub — Architecture

## 1. Network Topology & Packet Walkthroughs

### East-West Traffic (Spoke A → Spoke B)
1. Workload in `Spoke App (10.20.0.0/16)` sends HTTPS packet to `Spoke CDE (10.10.0.0/16)`.
2. Spoke App workload route table has a single route `0.0.0.0/0 -> Transit Gateway`.
3. TGW `spoke-rt` (associated with all spokes) has a single route `0.0.0.0/0 -> Inspection VPC TGW Attachment`.
4. Because `appliance_mode_support = "enable"` is configured on the Inspection VPC attachment, TGW hashes both directions of the flow to the **same Availability Zone**.
5. Inspection VPC `tgw-attach` subnet routes `0.0.0.0/0 -> Local AZ Inspection Endpoint` (ANFW or GWLB).
6. Firewall evaluates rules in `STRICT_ORDER`:
   - Priority 10: Automated Threat-Intel Blocklist (`SID 9000000+`)
   - Priority 20: North-South Ingress (`SID 3000000+`)
   - Priority 30: East-West Spoke Segmentation (`SID 1000000+`)
   - Priority 40: North-South Egress (`SID 2000000+`)
   - Default action: `aws:drop_strict` + `aws:alert_strict` (fail-closed)
7. Permitted packet exits the endpoint into the `inspection` subnet, whose route table sends `10.0.0.0/8 -> Transit Gateway`.
8. TGW `inspection-rt` delivers the packet to `Spoke CDE` via its propagated route.

### North-South Egress (Spoke → Internet)
1. Spoke routes `0.0.0.0/0 -> TGW (spoke-rt) -> Inspection VPC tgw-attach -> Local AZ Firewall Endpoint`.
2. After TLS SNI / Suricata IPS / Threat-Intel inspection, permitted packets route `0.0.0.0/0 -> Local AZ NAT Gateway -> IGW`.
3. Return packets hit `public-egress` subnet route table (`10.0.0.0/8 -> Local AZ Firewall Endpoint`) before returning to the Spoke, ensuring full stateful symmetry.

### North-South Ingress (Internet → Edge Workload)
1. Inbound packet hits Internet Gateway, which has an **Edge Route Table Association** (`igw_edge`) routing each public ingress subnet CIDR directly to the **Local AZ Firewall Endpoint**.
2. Firewall decrypts/inspects inbound payloads (e.g., blocking Log4Shell JNDI, Threat-Intel IPs, unauthorized SNI) before forwarding to the public ingress target.

## 2. Selecting `inspection_engine`

| Mode | Components Provisioned | Best For |
| :--- | :--- | :--- |
| `anfw` | AWS Network Firewall + Threat-Intel Lambda | Managed AWS-native Suricata IPS + TLS inspection with minimal EC2 ops |
| `gwlb_suricata` | Gateway Load Balancer + Hardened Suricata ASG | Full custom Suricata tuning, custom PCAP/EVE pipelines, or NVA parity |
| `dual_layer` *(prod default)* | Both AWS Network Firewall AND GWLB Suricata ASG | Maximum regulated defense-in-depth & independent secondary IPS inspection |
