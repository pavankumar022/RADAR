"""Print private Telegram chat IDs without displaying message content."""
import asyncio

from backend.services.telegram_notifier import telegram, token


async def main():
    if not token():
        raise SystemExit("Set TELEGRAM_BOT_TOKEN in .env first.")
    updates, error = await telegram("getUpdates", {"timeout": 0})
    if error:
        raise SystemExit(error)
    chats = [item.get("message", {}).get("chat", {}) for item in updates]
    ids = {chat["id"] for chat in chats if chat.get("type") == "private"}
    if not ids:
        raise SystemExit("Send /start privately to your bot, then run this command again.")
    for chat_id in sorted(ids):
        print(f"Private chat ID: {chat_id}")


if __name__ == "__main__":
    asyncio.run(main())
