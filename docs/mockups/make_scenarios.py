"""Writes the mockup screens as scenarios for seedsigner-lvgl-screens' screenshot_gen."""
import json
import sys

SIGN_ICON = ""
INFO = "#409cff"
CHANGE_ADDRESS = "tb1z60lwmlrax5jhxl5jvkk4zp5578rj50u93nnjwgq3lpryk7nlamfq8q4l72"
RECIPIENT = "tb1qqurswpc8qurswpc8qurswpc8qurswpc800zzll"


def nav(title, back=True):
    return {"title": title, "show_back_button": back, "show_power_button": False}


def approve(text, buttons):
    return {
        "top_nav": nav("Sign Transaction"),
        "status_type": "custom",
        "icon": SIGN_ICON,
        "icon_color": INFO,
        "status_headline": "",
        "text": text,
        "button_list": buttons,
        "is_bottom_list": True,
        "warning_edges": False,
    }


status = [
    ("approve_one_type", approve("SHRINCS signature\n1.0 sat/vB", ["Approve transaction"])),
    ("approve_choice", approve(
        "1.0 sat/vB with SHRINCS\n8.1 sat/vB with P-521", ["Sign with SHRINCS", "Sign with P-521"])),
    ("low_fee", {
        "top_nav": nav("Low Fee"),
        "status_type": "warning",
        "status_headline": "Too low for SHRINCS",
        "text": "It pays only 0.09 sat/vB. Nodes will not relay the transaction.",
        "button_list": ["Use P-521 instead", "Sign with SHRINCS"],
        "is_bottom_list": True,
        "warning_edges": False,
    }),
    ("export_intro", {
        "top_nav": nav("Export Wallet"),
        "status_type": "warning",
        "status_headline": "Test network only",
        "text": "Experimental signatures. Never send real bitcoin to this wallet.",
        "button_list": ["I understand"],
        "is_bottom_list": True,
        "warning_edges": False,
    }),
]
lists = [
    ("seed_options", {
        "top_nav": {"title": "73c5da0a", "icon": "", "icon_color": INFO, "show_back_button": True, "show_power_button": False},
        "is_button_text_centered": False,
        "is_bottom_list": True,
        "button_list": [{"label": "Scan transaction", "icon": ""}, "Export xpub", "Export P2MR wallet", "Address explorer"],
    }),
    ("separate_choice", {
        "top_nav": dict(nav("Signature Type"), icon=""),
        "is_button_text_centered": True,
        "text": "This fee pays 1.0 sat/vB with SHRINCS or 8.1 sat/vB with P-521.",
        "button_list": ["SHRINCS", "P-521"],
    }),
]
scenarios = {
    "large_icon_status_screen": {"context": status[0][1], "variations": [{"name": n, "context": c} for n, c in status]},
    "button_list_screen": {"context": lists[0][1], "variations": [{"name": n, "context": c} for n, c in lists]},
    "psbt_change_details_screen": {"context": {
        "top_nav": nav("Your Change"),
        "btc_amount": {"primary": "48,395", "unit": "tSats", "network": "T"},
        "address": CHANGE_ADDRESS,
        "address_type_label": "change address #0",
        "is_verified": True,
        "verified_text": "Address verified!",
        "button_list": ["Next"],
    }},
    "psbt_math_screen": {"context": {
        "top_nav": nav("Transaction Math"),
        "denomination": "sats",
        "num_recipients": 1,
        "amounts": {"input": "200,000", "spend": "150,000", "fee": "1,605", "change": "48,395"},
        "labels": {"inputs": "inputs", "recipients": "recipients", "fee": "fee", "change": "sats change"},
        "button_list": ["Review recipients"],
    }},
    "loading_spinner_screen": {"context": {"text": "Signing with SHRINCS...", "progress": 60}},
}
with open(sys.argv[1], "w") as f:
    json.dump(scenarios, f, indent=1)
