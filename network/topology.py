from mininet.cli import CLI
from mininet.log import setLogLevel
from mininet.net import Mininet
from mininet.node import OVSBridge
from mininet.topo import Topo


class LabTopology(Topo):
    def build(self):
        switch = self.addSwitch("s1")

        h1 = self.addHost("h1", ip="10.0.0.1/24")
        h2 = self.addHost("h2", ip="10.0.0.2/24")
        h3 = self.addHost("h3", ip="10.0.0.3/24")

        self.addLink(h1, switch)
        self.addLink(h2, switch)
        self.addLink(h3, switch)


if __name__ == "__main__":
    setLogLevel("info")
    network = Mininet(topo=LabTopology(), switch=OVSBridge, controller=None)

    try:
        network.start()
        CLI(network)
    finally:
        network.stop()
