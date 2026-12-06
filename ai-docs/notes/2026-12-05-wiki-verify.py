"""Wiki verification for scamwright 0.2.1: runs every example shown on the wiki against sw.py.

Usage: python 2026-12-05-wiki-verify.py <path to sw.py>
"""
import subprocess
import sys

SW = sys.argv[1]
CASES = [
    ("toll", ["scan", "--text", "TxTag: You have an unpaid toll balance of $4.35. Pay now: https://txtag-pay.top/pay"]),
    ("irs-gift", ["scan", "--text", "This is the IRS. You owe back taxes. Buy Google Play gift cards and read me the numbers or a warrant will be issued."]),
    ("rental", ["scan", "--text", "I'm working overseas right now so I can't show you the apartment. Wire the deposit to hold it and I'll mail you the keys."]),
    ("petition", ["scan", "--text", "Hey Sam! This is Dana with Civic Voices. Sign the petition today - civicvoices.info/k3Zp Reply STOP to unsubscribe"]),
    ("url-paypal", ["url", "https://paypal-secure-login.com/x"]),
    ("url-several", ["url", "https://pollsample-research.netlify.app/hd-7/?id=QX7RB2KD", "http://192.168.4.20:8080/login", "https://www.usps.com/"]),
    ("url-at", ["url", "https://www.chase.com@evil.example/login"]),
    ("url-json", ["url", "--json", "bit.ly/3xYz"]),
]

for name, args in CASES:
    print(f"=== {name}: sw.py {' '.join(args)}")
    r = subprocess.run([sys.executable, "-I", SW] + args, capture_output=True, text=True, encoding="utf-8")
    sys.stdout.write(r.stdout)
    if r.stderr:
        sys.stdout.write("stderr: " + r.stderr)
    print(f"exit: {r.returncode}")
# stdin case
print("=== stdin: sw.py scan < message")
r = subprocess.run([sys.executable, "-I", SW, "scan"], input="Dear customer, your account has been locked. Click here to verify your account.",
                   capture_output=True, text=True, encoding="utf-8")
sys.stdout.write(r.stdout)
print(f"exit: {r.returncode}")
