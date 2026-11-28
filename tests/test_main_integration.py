import asyncio
import unittest
from unittest.mock import AsyncMock, MagicMock, patch
from aiogram.types import Message, User

class TestMainIntegration(unittest.IsolatedAsyncioTestCase):
    async def test_auth_check_in_terminal_handler(self):
        import main
        msg = MagicMock(spec=Message)
        msg.from_user = User(id=9999999, is_bot=False, first_name="Hacker")
        msg.text = "/sh whoami"
        msg.answer = AsyncMock()

        with patch("auth_manager.is_authenticated", return_value=False):
            await main.terminal_command_handler(msg)
            self.assertTrue(msg.answer.called)
            answer_text = msg.answer.call_args[0][0].lower()
            self.assertTrue("ruxsat" in answer_text or "login" in answer_text)

    async def test_boot_check_in_background_tasks(self):
        import background_tasks
        mock_bot = MagicMock()
        with patch("boot_notifier.check_boot_and_notify", new_callable=AsyncMock) as mock_boot:
            mock_boot.return_value = True
            with patch("background_tasks.check_services_and_alert", new_callable=AsyncMock):
                with patch("asyncio.sleep", side_effect=asyncio.CancelledError):
                    try:
                        await background_tasks.start_server_monitoring(mock_bot)
                    except asyncio.CancelledError:
                        pass
            self.assertTrue(mock_boot.called)

    async def test_telegram_ai_and_security_auth_enforcement(self):
        import main
        from aiogram.types import CallbackQuery

        msg = MagicMock(spec=Message)
        msg.from_user = User(id=777, is_bot=False, first_name="Owner")
        msg.text = "/ai Check my server health"
        msg.answer = AsyncMock()

        # Unauthorized rejected
        with patch("auth_manager.is_authenticated", return_value=False):
            await main.security_handler(msg)
            self.assertIn("Ruxsat", msg.answer.call_args[0][0])

        # Authorized AI query executes cleanly
        wait_stub = MagicMock()
        wait_stub.delete = AsyncMock()
        msg.answer = AsyncMock(side_effect=[wait_stub, None])
        with patch("auth_manager.is_authenticated", return_value=True):
            await main.ai_menu_handler(msg, MagicMock())
            self.assertGreaterEqual(msg.answer.call_count, 2)

        # Unauthorized callback rejected
        cb = MagicMock(spec=CallbackQuery)
        cb.from_user = User(id=888, is_bot=False, first_name="Stranger")
        cb.data = "app_yes:abc123"
        cb.answer = AsyncMock()
        with patch("auth_manager.is_authenticated", return_value=False):
            await main.callback_approval_decision(cb)
            cb.answer.assert_called_with("⛔️ Ruxsat yo'q!", show_alert=True)

if __name__ == "__main__":
    unittest.main()
