
import asyncio
import logging
import re
from base64 import b64decode
from typing import Dict, Optional

from Crypto.Cipher import AES
from Crypto.Util.Padding import unpad

from pyrogram import Client, filters
from pyrogram.types import Message
from pyrogram.handlers import MessageHandler

from config import auth_users


def is_authorized(user_id: int) -> bool:
    return bool(auth_users and user_id in auth_users)


async def ask_user(
    bot: Client,
    m: Message,
    editable: Message,
    text: str,
    user_id: int,
    timeout: int = 120
) -> Optional[str]:

    await editable.edit(text)

    future = asyncio.get_running_loop().create_future()
    group = -id(future)

    async def capture_message(client, message):
        if not future.done():
            future.set_result(message)

    handler = MessageHandler(
        capture_message,
        filters.chat(m.chat.id) & filters.user(user_id) & filters.text
    )

    bot.add_handler(handler, group)

    try:
        msg = await asyncio.wait_for(future, timeout=timeout)
        val = (msg.text or "").strip()

        try:
            await msg.delete()
        except Exception:
            pass

        return val

    except asyncio.TimeoutError:
        await editable.edit("**Timeout! You took too long to respond.**")
        return None

    except Exception as e:
        logging.exception("Error during input listener:")
        await editable.edit(f"**Error:** `{e}`")
        return None

    finally:
        bot.remove_handler(handler, group)


def extract_url_from_video_details(item: Dict) -> str:
    if not isinstance(item, dict):
        return ""

    for key in ("url", "link", "video_url", "download_url"):
        value = item.get(key)
        if isinstance(value, str) and value.startswith(("http://", "https://")):
            return value

    for value in item.values():
        if isinstance(value, dict):
            result = extract_url_from_video_details(value)
            if result:
                return result

    return ""


def appx_decrypt(enc: str) -> str:
    try:
        decoded = b64decode(enc)
        key = b"0123456789abcdef"
        iv = b"0123456789abcdef"

        cipher = AES.new(key, AES.MODE_CBC, iv)
        decrypted = unpad(cipher.decrypt(decoded), AES.block_size)

        return decrypted.decode("utf-8")

    except Exception:
        logging.exception("Appx decryption failed")
        return ""
        
