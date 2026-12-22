# Testing the gdpr branch

This guide is for people who already run openHop Repeater on a Raspberry Pi
and want to test this fork's `gdpr` branch before it is offered upstream.

## What the branch does

It adds one optional block, `mqtt_brokers.gdpr`, to `config.yaml`. Each switch
in it withholds one kind of personal data from MQTT: channel messages (Public,
listed hashtag channels, private channels), positions in companion and sensor
adverts, direct messages and logins, the email claim in the broker login, and,
in an `extra` group, `#wardriving`, the node name, the relay path, SNR/RSSI,
companion adverts, requests/responses, traces and discovery. A withheld packet
is not published at all. A published packet is never changed inside its
payload, so its hash still matches other observers' copies. Your node's own
advert is always published. The switches apply to every broker the node uses.
The branch does **not** change the radio: the node hears, relays and answers
exactly as before. It also does not change what other observers publish.
**With no `gdpr` block, nothing changes.**

## Install the branch (native install with `manage.sh`)

Run these in the `openhop_repeater` folder you cloned when you installed. The
upgrade installs from that local checkout and keeps your configuration (it
also makes a backup of `/etc/openhop_repeater`).

```bash
cd openhop_repeater
git branch --show-current          # note this, to go back later
git remote add sweden-mesh https://github.com/sweden-mesh/openhop_repeater.git
git fetch sweden-mesh
git checkout -b gdpr sweden-mesh/gdpr
sudo bash ./manage.sh upgrade
```

While you test, do not use the web interface's upgrade or branch switch: it
installs from upstream and replaces the branch.

### Go back to upstream

```bash
cd openhop_repeater
git checkout main                  # or the branch you noted above
sudo bash ./manage.sh upgrade
```

Remove the `gdpr:` block from your config too, or leave it: upstream reads only the keys it knows (it looks them up by name), so it should ignore the block.

### Docker

Build the image from a checkout of the branch (same `git` commands as above),
then:

```bash
docker compose -f docker-compose.yml -f docker-compose.build.yml up -d --build
```

To go back, select the published image in `.env` and run
`docker compose pull` and `docker compose up -d`.

## Configure

Edit `/etc/openhop_repeater/config.yaml` and add a `gdpr:` block inside
`mqtt_brokers:`, at the same level as `iata_code`. Then restart:

```bash
sudo systemctl restart openhop-repeater
sudo journalctl -u openhop-repeater -f
```

All the switches, with their defaults, are in `config.yaml.example` (search for
`gdpr:`). Every `forward_*` switch is `true` (forward) by default.

**Example 1: withhold everything in the standard group.**

```yaml
mqtt_brokers:
  iata_code: "..."
  gdpr:
    enable: true
```

**Example 2: pick single switches.**

```yaml
mqtt_brokers:
  iata_code: "..."
  gdpr:
    forward_public: false          # no Public channel messages
    forward_hash_channels: false   # no messages on the channels listed below
    channels: ["#test", "#local"]  # up to 8 names
    forward_positions: false       # no companion/sensor adverts with a position
    extra:
      hash_names: true             # origin becomes the first 6 key bytes, in hex
      forward_signal: false        # no SNR, RSSI or score
```

`enable: true` sets every switch in its group to withhold, and you can then set
single switches back to `true`. `extra.enable: true` does the same for the
`extra` group. If the block cannot be read (a misspelled key, a value that is
not true/false or on/off, a bad channel list), the node withholds **every**
kind and logs `Unreadable gdpr settings, withholding every kind from MQTT: ...`.
Look for that line in the journal after a restart.

## What to check on the broker

You cannot usually subscribe on a public broker, so add a local test broker on
the Pi. The switches apply to it in the same way as to the other brokers.

```bash
sudo apt install mosquitto mosquitto-clients
```

The default Debian configuration accepts anonymous clients on localhost only.
Add this broker to the `brokers:` list in `mqtt_brokers`, then restart the
service:

```yaml
    - name: "local-test"
      enabled: true
      host: "127.0.0.1"
      port: 1883
      transport: "tcp"
      format: "meshcoretomqtt"
      use_jwt_auth: false
```

Watch what the node publishes:

```bash
mosquitto_sub -h 127.0.0.1 -t 'meshcore/#' -v
```

Topics are `meshcore/<IATA>/<PUBLIC_KEY>/packets` and `.../status`. Check:

1. **No block:** the messages look as they did before you installed the branch,
   and the status message has no `gdpr` object.
2. **Withheld kinds stop.** In `packets`, `packet_type` is the payload type:
   `5` channel message, `4` advert, `2` direct message. With
   `forward_public: false`, Public messages stop while the radio still relays
   them (compare with the dashboard's packet list).
3. **`hash_names: true`:** `origin` in `packets` and `status` becomes 12
   upper-case hex digits, the same digits that start `origin_id`.
4. **`forward_signal: false`:** `SNR`, `RSSI` and `score` are gone from `packets`.
   **`forward_path: false`:** `raw` gets shorter for relayed packets, `len`
   matches it, and `hash` does not change.
5. **The status message** (retained) has a `gdpr` object. Example 2 gives
   `"gdpr": {"gdpr": "partial", "extra": "partial", "forward_public": "off", ...}`.
   The group values are `on`, `partial` or `off`. For each `forward_*` switch,
   `on` means forwarded. For `extra.hash_names`, `on` means the name is replaced.

## Report back

Open an issue on https://github.com/sweden-mesh/openhop_repeater/issues with:

- the version: `firmware_version` from the status message, or the output of
  `git -C openhop_repeater rev-parse --short HEAD`
- your `gdpr:` block (never paste passwords, tokens or your email address)
- what you checked, what you saw, and what you expected instead
- any journal lines about MQTT or gdpr
  (`sudo journalctl -u openhop-repeater --since "1 hour ago"`)

A report that says "it all worked" is also useful.
