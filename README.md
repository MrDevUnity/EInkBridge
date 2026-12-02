# Phone Bridge

Lets a computer without Bluetooth use a phone's Bluetooth.

Open the page in **Bluefy** (iPhone) or Chrome (Android), type the pairing code shown
on the computer, then connect to the device. The computer sends the bytes to write;
this page writes them and reports back.

Messages go through two public MQTT relays (`broker.emqx.io`, `broker.hivemq.com`)
and are end-to-end encrypted with a key derived from the pairing code (see `pair.js`).
