import tempfile
from pathlib import Path

import login_system as ls


def run_all_tests():
    fake_time = [1_700_000_000.0]
    ls.now = lambda: fake_time[0]
    ls.users.clear()

    with tempfile.TemporaryDirectory() as tmpdir:
        ls.LOG_FILE = Path(tmpdir) / "login_attempts.log"

        ls.add_user("demo", "Practice-Only-Pass-1")
        ls.add_user("alice", "Alice-Practice-Pass-2")

        # 1. demo + correct password
        msg1 = ls.login("demo", "Practice-Only-Pass-1")
        assert "Welcome" in msg1 and ls.users["demo"]["failed"] == 0, msg1

        # 2. demo + wrong password, twice
        msg2a = ls.login("demo", "wrong-1")
        msg2b = ls.login("demo", "wrong-2")
        assert msg2a == ls.SAME_MESSAGE == msg2b
        assert ls.users["demo"]["failed"] == 2
        assert ls.users["demo"]["locked_until"] == 0.0

        # 3. demo + correct password -> resets counter
        msg3 = ls.login("demo", "Practice-Only-Pass-1")
        assert "Welcome" in msg3 and ls.users["demo"]["failed"] == 0

        # 4. demo + wrong password, 3 times -> locks & shows duration
        assert ls.login("demo", "bad-1") == ls.SAME_MESSAGE
        assert ls.login("demo", "bad-2") == ls.SAME_MESSAGE
        msg4 = ls.login("demo", "bad-3")
        assert "locked" in msg4.lower() and "5 minute" in msg4.lower(), msg4

        # 5. demo + CORRECT password during lock -> refused with time left
        fake_time[0] += 120  # 2 minutes into the 5-minute lock
        msg5 = ls.login("demo", "Practice-Only-Pass-1")
        assert "locked" in msg5.lower() and "3m" in msg5.lower(), msg5

        # 6. advance past 5 minutes -> login works
        fake_time[0] += (5 * 60) - 120 + 1
        msg6 = ls.login("demo", "Practice-Only-Pass-1")
        assert "Welcome" in msg6 and ls.users["demo"]["failed"] == 0, msg6

        # 7. unknown-user + any password -> exact same message
        msg7 = ls.login("ghost-user", "anything")
        assert msg7 == ls.SAME_MESSAGE

        # 8. inspect users dict -> only salt & hash, no plain password
        demo_rec = ls.users["demo"]
        assert set(demo_rec.keys()) == {"salt", "hash", "failed", "locked_until"}
        assert isinstance(demo_rec["salt"], bytes) and len(demo_rec["salt"]) == 16
        assert isinstance(demo_rec["hash"], bytes) and len(demo_rec["hash"]) == 32

        # 9. inspect log file -> one line per attempt, no secrets
        lines = ls.LOG_FILE.read_text(encoding="utf-8").splitlines()
        assert len(lines) == 10, f"Expected 10 log lines, got {len(lines)}"
        for line in lines:
            assert "Practice-Only-Pass-1" not in line
            assert "wrong-" not in line
            assert "bad-" not in line
            assert " result=SUCCESS" in line or " result=FAILURE" in line
        assert "username=unknown-user result=FAILURE" in lines[-1]

        # 10. two users: lock one, other can still log in
        ls.login("demo", "bad-1")
        ls.login("demo", "bad-2")
        ls.login("demo", "bad-3")
        msg10 = ls.login("alice", "Alice-Practice-Pass-2")
        assert "Welcome, alice!" in msg10, msg10

    print("All 10 tests passed.")


if __name__ == "__main__":
    run_all_tests()