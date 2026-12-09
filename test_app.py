import json
from pathlib import Path
import tempfile
import unittest

from app import (
    _validate_iface_name,
    encode_len,
    legacy_md5_response,
    load_config,
    merge_registration_fallback,
    parse_monitor,
    parse_scan,
    parse_sentence,
    pick_wireless_iface,
)


class SignalMeterTests(unittest.TestCase):
    def test_encode_len_boundaries(self) -> None:
        self.assertEqual(encode_len(0), b"\x00")
        self.assertEqual(encode_len(127), b"\x7f")
        self.assertEqual(encode_len(128), b"\x80\x80")
        self.assertEqual(encode_len(0x4000), b"\xc0\x40\x00")

    def test_parse_sentence_and_monitor_wireless(self) -> None:
        raw = parse_sentence([
            "=status=connected-to-ess",
            "=ssid=ExampleWiFi",
            "=bssid=AA:BB:CC:DD:EE:FF",
            "=signal-strength=-49",
            "=signal-strength-ch0=-60",
            "=signal-strength-ch1=-49",
            "=signal-to-noise=61",
            "=tx-ccq=91",
            "=rx-ccq=98",
            "=p-throughput=111387",
        ])
        mon = parse_monitor(raw)
        self.assertEqual(mon["signal"], -49)
        self.assertEqual(mon["ch0"], -60)
        self.assertEqual(mon["snr"], 61)
        self.assertEqual(mon["p_throughput_mbps"], 111.4)

    def test_parse_monitor_wifi_v7_fields(self) -> None:
        mon = parse_monitor({
            "state": "running",
            "ssid": "Office5G",
            "mac-address": "11:22:33:44:55:66",
            "frequency": "5180",
            "signal": "-54dBm",
            "snr": "42",
        })
        self.assertEqual(mon["status"], "running")
        self.assertEqual(mon["signal"], -54)
        self.assertEqual(mon["channel"], "5180")
        self.assertEqual(mon["snr"], 42)
        self.assertEqual(mon["bssid"], "11:22:33:44:55:66")

    def test_registration_fallback_for_ap_mode(self) -> None:
        mon = parse_monitor({"status": "running-ap", "channel": "2412/20-Ce/gn"})
        merged = merge_registration_fallback(
            mon,
            [
                {"mac-address": "AA:00:00:00:00:01", "signal-strength": "-72@6Mbps", "tx-ccq": "80"},
                {"mac-address": "AA:00:00:00:00:02", "signal-strength": "-55@54Mbps", "tx-ccq": "96", "signal-to-noise": "48"},
            ],
        )
        self.assertEqual(merged["signal"], -55)
        self.assertEqual(merged["bssid"], "AA:00:00:00:00:02")
        self.assertEqual(merged["tx_ccq"], 96)
        self.assertEqual(merged["snr"], 48)
        self.assertEqual(merged["registered_clients"], 2)

    def test_parse_scan_deduplicates_and_supports_wifi_v7(self) -> None:
        aps = parse_scan([
            {"address": "AA:BB:CC:00:00:01", "ssid": "Weak", "sig": "-78", "snr": "25"},
            {"bssid": "AA:BB:CC:00:00:02", "ssid": "Strong", "signal": "-31", "snr": "77"},
            {"address": "AA:BB:CC:00:00:01", "ssid": "Weak", "sig": "-70", "snr": "33"},
        ])
        self.assertEqual(len(aps), 2)
        self.assertEqual(aps[0]["ssid"], "Strong")
        self.assertEqual(aps[0]["sig"], -31)
        self.assertEqual(aps[1]["sig"], -70)

    def test_pick_wireless_iface_prefers_running_enabled(self) -> None:
        self.assertEqual(
            pick_wireless_iface([
                {"name": "wlan5", "disabled": "true", "running": "false"},
                {"name": "wlan1", "disabled": "false", "running": "true"},
            ]),
            "wlan1",
        )
        self.assertEqual(
            pick_wireless_iface([{"name": "wifi2", "disabled": "false", "running": "false"}]),
            "wifi2",
        )
        self.assertIsNone(pick_wireless_iface([]))

    def test_load_config_precedence_and_defaults(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cfg_path = Path(tmp) / "config.json"
            cfg_path.write_text(json.dumps({
                "host": "192.168.88.1",
                "user": "meter",
                "password": "",
                "tls": True,
                "iface": "wifi1",
            }), encoding="utf-8")

            cfg = load_config(cfg_path, env={})
            self.assertEqual(cfg["host"], "192.168.88.1")
            self.assertEqual(cfg["api_port"], 8729)
            self.assertTrue(cfg["tls"])
            self.assertEqual(cfg["iface"], "wifi1")

            cfg_env = load_config(cfg_path, env={"MT_HOST": "10.0.0.1", "MT_TLS": "false", "MT_API_PORT": "8728"})
            self.assertEqual(cfg_env["host"], "10.0.0.1")
            self.assertFalse(cfg_env["tls"])
            self.assertEqual(cfg_env["api_port"], 8728)

    def test_legacy_md5_response_format(self) -> None:
        resp = legacy_md5_response("", "0102030405060708090a0b0c0d0e0f10")
        self.assertTrue(resp.startswith("00"))
        self.assertEqual(len(resp), 34)

    def test_validate_iface_name_rejects_control_chars(self) -> None:
        self.assertEqual(_validate_iface_name("wlan1"), "wlan1")
        self.assertEqual(_validate_iface_name("wifi1-5g"), "wifi1-5g")
        with self.assertRaises(ValueError):
            _validate_iface_name("wlan1\n/quit")
        with self.assertRaises(ValueError):
            _validate_iface_name("")


if __name__ == "__main__":
    unittest.main()
