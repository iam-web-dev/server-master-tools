"""
Simple and convenient single-file bot script.
Just enter TOKEN and TARGET_ID to run.
"""

import asyncio
from datetime import datetime
from zoneinfo import ZoneInfo
from aiogram import Bot, Dispatcher, types
from aiogram.filters import CommandStart

# 1. BOT TOKEN (Token from BotFather)
BOT_TOKEN = "YOUR_BOT_TOKEN_HERE"

# 2. Telegram ID to send messages to
TARGET_CHAT_ID = 123456789  # Change this

# Tashkent timezone (UTC+5)
TASHKENT_TZ = ZoneInfo("Asia/Tashkent")

bot = Bot(token=BOT_TOKEN)
dp = Dispatcher()


async def send_time_every_minute():
    """Function that sends the time to the specified ID every 60 seconds"""
    while True:
        try:
            # Synchronize to the exact start of the minute
            now = datetime.now(TASHKENT_TZ)
            sleep_sec = 60 - now.second - (now.microsecond / 1_000_000)
            await asyncio.sleep(sleep_sec)

            current_time = datetime.now(TASHKENT_TZ).strftime("%H:%M:%S (%d.%m.%Y)")
            await bot.send_message(
                chat_id=TARGET_CHAT_ID,
                text=f"⏰ Current time: {current_time}"
            )
        except Exception as e:
            print(f"Error occurred: {e}")
            await asyncio.sleep(5)


@dp.message(CommandStart())
async def start_handler(message: types.Message):
    await message.answer(
        f"Hello, {message.from_user.full_name}!\n"
        f"Your Telegram ID: {message.from_user.id}"
    )


async def main():
    # Start the background task
    asyncio.create_task(send_time_every_minute())
    print("Bot started and time sending initiated...")
    await dp.start_polling(bot)


if __name__ == "__main__":
    asyncio.run(main())