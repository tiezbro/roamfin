# Roamfin

**Base Network Identity** is the confirmed set of LAN ranges and client entrances for one Base Network. The exit is separately authorized.

**Client entrance** is the verified MAC of the physical default gateway on one authorized LAN prefix. Its observed IPv4 address may change. The router's own upstream hop can be different.

**Location** describes how fresh physical observations compare with the **Base Network Identity**. It grants no access and says nothing about reachability.

**Management router** is the SSH host an administrator verifies to collect network evidence. It may be a secondary router on the same LAN as the **Client entrance**.

**Exit node** is the separately authorized peer that carries public traffic when selected and verified. A device can also publish a **LAN route** under separate authorization.

**LAN route** is a path to an approved prefix through its verified publisher. Receiving the route establishes a path without proving that every service on it is reachable.

**Probe router** is a router chosen for latency measurement on an approved LAN. Its address grants no authority to identify a **Client entrance**, manage a device or select an **Exit node**.
