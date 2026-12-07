import os
import sys

import requests


def main() -> int:
    token = os.environ.get("TELEGRAM_BOT_TOKEN", "").strip()
    chat_id = os.environ.get("TELEGRAM_CHAT_ID", "").strip()
    if not token or not chat_id:
        print("Telegram test failed: one or both GitHub secrets are missing.")
        return 1

    url = f"https://api.telegram.org/bot{token}/sendMessage"
    try:
        response = requests.post(
            url,
            json={
                "chat_id": chat_id,
                "text": "✅ اتصال Windscribe Pro Finder به تلگرام برقرار است. این یک پیام آزمایشی است.",
                "disable_web_page_preview": True,
            },
            timeout=20,
        )
    except requests.RequestException as exc:
        # Do not print exception details: request URLs contain the bot token.
        print(f"Telegram network request failed ({type(exc).__name__}).")
        return 1

    try:
        payload = response.json()
    except ValueError:
        print(f"Telegram returned a non-JSON response (HTTP {response.status_code}).")
        return 1

    if response.status_code != 200 or not payload.get("ok"):
        description = str(payload.get("description", "Unknown Telegram API error"))
        print(f"Telegram rejected the test message (HTTP {response.status_code}): {description}")
        return 1

    print("Telegram connection test succeeded; the test message was accepted by Telegram.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
