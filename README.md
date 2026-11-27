# tcl-sweeva-matter

Expose your **TCL Sweeva** robot vacuum (tested live on **TCL Sweeva 6500**) directly to **Apple Home**, **Google Home**, and **Home Assistant** as a **native Matter 1.4 Robotic Vacuum Cleaner** — no Homebridge, no Scrypted switch hack, and no third-party cloud relay.

## Features

- **Native Robot Vacuum tile in Apple Home** (iOS 18.4+ with an Apple TV or HomePod as Home Hub)
- **Start, Pause, Resume & Send to Dock** via TCL's AWS IoT commands (`houseClean`, `cleanSwitch`, `chargeSwitch`) — true pause/resume in place separate from docking
- **Custom Room / Area Cleaning (`ServiceArea`)** — includes a built-in localhost visual floor-map editor (`npm run zones`) so you can draw your own named rooms/areas on your Sweeva's real LiDAR map and trigger them natively in Apple Home & Siri (always preserving your existing No-Go zones!)
- **Play Sound to Locate (`Identify`)** via `findRobot` — automatically unmutes the robot temporarily if its voice volume is muted (`< 30` or muted), plays the locator chime, and restores your original volume 6 seconds later
- **4-Level Suction Control** (even mid-clean via `DirectModeChange`):
  | Apple Home Label | Sweeva Suction Level | `fanMode` |
  |---|---|---|
  | **Quiet** | Quiet | `0` |
  | **Automatic** | Standard | `1` |
  | **Deep Clean** | Strong | `2` |
  | **Max** | Max | `3` |
- **Two-way live sync** (status, battery %, charging state, and suction level synced every 30s from AWS IoT Shadow)
- **Siri support** (*"Hey Siri, start the vacuum"*, *"Send the vacuum to the dock"*, *"Set the vacuum to Quiet"*)
- **Zero manual device ID hunting** — automatically discovers your regional TCL cloud, Sweeva `deviceId`/`productKey`, and active `mapId` on first run
- **Resilient error handling** — ignores nuisance dust-bag/filter sensor alerts so Apple Home never locks out vacuum controls

## Requirements

- **Node.js 20+** on an always-on machine on the same LAN as your Matter hub (Mac mini, Raspberry Pi, Linux box, etc.)
- A **TCL Home** account with your Sweeva vacuum linked
- For Apple Home: **iOS 18.4+** and an **Apple Home Hub** (Apple TV or HomePod)

## Quick Start

```bash
git clone https://github.com/Arteleon/tcl-sweeva-matter.git
cd tcl-sweeva-matter
npm install
npm start
```

1. Enter your **TCL Home email & password** when prompted.
   - Your password input is masked and hashed locally (`TCL_PASS_MD5`) — **no plaintext password is written to disk**.
   - Your vacuum (`deviceId`, `productKey`, `mapId`) and a **unique random Matter pairing passcode/discriminator** are automatically discovered/generated and saved to `.env` (`chmod 600`).
2. Scan the printed **Matter QR code** in **Apple Home (`+` → Add Accessory)** (or enter the displayed manual pairing code).
   - If iOS shows *"Uncertified Accessory"*, tap **Add Anyway** (standard for self-hosted Matter bridges).

## Custom Rooms / Area Cleaning (Visual Map Editor)

TCL's native app often loses or fails to split rooms. You can define your own permanent named rooms/areas directly on your Sweeva's floor map and expose them natively in Apple Home:

```bash
npm run zones
```

1. Open `http://127.0.0.1:8765` in your browser (bound strictly to localhost).
2. Click & drag rectangles over your floor plan, name each room (e.g., *Living Room*, *Kitchen*, *Hallway*), pick an optional room icon type, and click **Save Zones**.
3. Zones are saved to `zones.json` (`chmod 600`, gitignored) and hot-reloaded into Matter's `ServiceArea` cluster — your existing red No-Go zones from the TCL app are automatically preserved on every zone clean.

## Run Automatically in the Background

### macOS (`launchd`)

After pairing once with `npm start`, press `Ctrl+C` and run:

```bash
./install-autostart-macos.sh
```

Useful commands:
- View logs: `tail -f sweeva-matter.log`
- Restart: `launchctl kickstart -k "gui/$(id -u)/com.tcl-sweeva.matter"`
- Uninstall: `launchctl bootout "gui/$(id -u)" ~/Library/LaunchAgents/com.tcl-sweeva.matter.plist && rm ~/Library/LaunchAgents/com.tcl-sweeva.matter.plist`

### Linux (`systemd`)

See [contrib/tcl-sweeva-matter.service](contrib/tcl-sweeva-matter.service) for a ready-to-use hardened systemd user service.

## Configuration

All settings live in `.env` (see [.env.example](.env.example)):

| Variable | Description | Default |
|---|---|---|
| `TCL_USER` | TCL Home account email/username | *(prompted)* |
| `TCL_PASS_MD5` | MD5 hash of TCL password (auto-generated on first run) | *(prompted)* |
| `TCL_DEVICE_ID` | Vacuum Device ID | *(auto-discovered)* |
| `TCL_PRODUCT_KEY` | Vacuum Product Key | *(auto-discovered)* |
| `TCL_DEVICE_NAME` | Name shown in Matter controllers | *(auto-discovered)* |
| `TCL_MAP_ID` | Active floor map ID | *(auto-discovered)* |
| `MATTER_PASSCODE` | Random 8-digit Matter setup PIN | *(auto-generated)* |
| `MATTER_DISCRIMINATOR` | Random 12-bit Matter discriminator | *(auto-generated)* |
| `MATTER_PORT` | Local UDP port for Matter | `5541` |
| `MATTER_INTERFACE` | Optional LAN interface name (e.g. `en0`, `en1`, `eth0`) to pin mDNS | *(all interfaces)* |
| `POLL_INTERVAL_SEC` | Shadow status sync interval in seconds (min `10`) | `30` |

## Security

See [SECURITY.md](SECURITY.md) for full details:
- Plaintext password is never stored on disk (only `TCL_PASS_MD5` in a `chmod 600` `.env`).
- Temporary AWS STS/Cognito/TCL tokens stay in memory only and are never logged.
- Every installation generates its own cryptographically random Matter setup passcode and discriminator.
- Dynamic regional TCL and AWS endpoints are strictly validated against HTTPS/WSS domain allowlists before sending tokens or SigV4 signatures.

## Troubleshooting

- **Apple Home hangs on "Connecting..." during pairing:** If your host runs VPNs (Tailscale, WireGuard) or VM bridges (Parallels, Docker), set `MATTER_INTERFACE="en0"` (or `en1` / `eth0`) in `.env` to pin mDNS strictly to your LAN interface, then restart.
- **Re-pairing from scratch:** Remove the accessory in Apple Home, delete `matter-storage/`, and start the server again.
- **Compatibility:** Developed and live-tested on a **TCL Sweeva 6500** (`category: RV`, `platform: TCLIOT`). Other Sweeva models using TCL's AWS IoT cloud (`houseClean` / `chargeSwitch` / `fanMode`) should work similarly — PRs and model reports are welcome!

## Credits & Disclosure

- Built with AI assistance and reverse-engineered/tested live against real **TCL Sweeva 6500** hardware.
- Matter implementation powered by [matter.js](https://github.com/matter-js/matter.js) (`@matter/main`).
- TCL Home login & Cognito token flow inspired by [ha-tcl-home-unofficial-integration](https://github.com/nemesa/ha-tcl-home-unofficial-integration).
- Not affiliated with or endorsed by TCL.

## License

[MIT](LICENSE)
