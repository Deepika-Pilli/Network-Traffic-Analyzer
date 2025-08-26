from scapy.all import sniff
from scapy.layers.inet import IP
from collections import Counter
import matplotlib.pyplot as plt

protocol_counter = Counter()

def process_packet(pkt):
    if pkt.haslayer(IP) and pkt[IP].proto == 6:  # 6 = TCP
        protocol_counter["TCP"] += 1

print("Capturing 20 TCP packets...")
sniff(filter="tcp", prn=process_packet, count=20)

# Print the count
print("\nProtocol Count:")
for proto, count in protocol_counter.items():
    print(f"{proto}: {count}")

# Plot the result
plt.bar(protocol_counter.keys(), protocol_counter.values())
plt.xlabel("Protocol")
plt.ylabel("Number of Packets")
plt.title("20 TCP Packets Captured")
plt.show()

