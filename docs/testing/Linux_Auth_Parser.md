# Linux SSH Authentication Parser (`linux_auth.py`)

**Date:** 18 October 2026   
**Author:** GK Thabethe     
**GitHub:** [love-eskom](https://github.com/love-eskom)

---

## 1. `linux_auth.py` — The Parser

### Purpose

Turn raw Linux SSH login logs into clean, standard `EventSchema` objects.

### How it works

```text
Raw log -> Match text -> Pull out fields -> Check values -> EventSchema

```

### Key parts of the code

* **`class LinuxAuthParser(BaseParser)`:** Follows the main rules set by `BaseParser`.
* **`re.compile(...)`:** Saves a search pattern so the code can reuse it fast.
* **`(?P<user>...)`:** Names a section of the pattern so we can easily grab the username.
* **`match.groupdict()`:** Puts all the grabbed pieces into a Python dictionary.
* **`datetime.strptime(...)`:** Turns the date and time text into a real Python `datetime` object.
* **`ipaddress.ip_address(...)`:** Checks that the IP address is real and properly formatted.
* **`return None`:** Ignores log lines that are broken or not about SSH logins.

### Regex quick guide

| Syntax | What it means |
| --- | --- |
| `\d+` | One or more numbers |
| `\s+` | One or more spaces |
| `\S+` | One or more characters that are not spaces |
| `[...]` | A set of allowed characters |
| `(...)` | Groups part of the pattern together |
| `(?P<name>...)` | Groups part of the pattern and gives it a name |
| `|` | OR — matches either the left side or the right side |
| `\[` and `\]` | Matches actual `[` and `]` brackets |

> **Why we check values separately:** Regex only finds text that looks right—it cannot tell if an IP address or date is actually valid. Checking the IP and timestamp separately catches bad data before we build an `EventSchema`.

---

## 2. `test_linux_auth_parser.py` — The Tests

### Purpose

Make sure the parser works as expected without needing real log files or a live server.

### Key testing tools

* **`@pytest.fixture`:** Creates one parser setup that all tests can share.
* **`def test_...`:** Defines a single test.
* **`assert`:** Checks if the code gave the right answer.
* **`isinstance(event, EventSchema)`:** Checks that the result is an `EventSchema` object.
* **`is None`:** Checks that bad or unrelated log lines were safely ignored.

### What we test & example checks

1. **Failed SSH login:** Returns an `EventSchema` where `status` is `"Failed"`.

```python
event = parser.parse(failed_ssh_log_line)
assert isinstance(event, EventSchema)
assert event.status == "Failed"

```

2. **Successful SSH login:** Returns an `EventSchema` where `status` is `"Success"`.

```python
event = parser.parse(accepted_ssh_log_line)
assert isinstance(event, EventSchema)
assert event.status == "Success"

```

3. **Invalid username attempt:** Saves the wrong username that was tried.

```python
event = parser.parse(invalid_user_log_line)
assert isinstance(event, EventSchema)
assert event.username == "admin"

```

4. **Unrelated log:** Ignores the line and returns `None`.

```python
assert parser.parse(unrelated_log_line) is None

```

5. **Missing username:** Ignores the line and returns `None`.

```python
assert parser.parse(missing_user_log_line) is None

```

6. **Invalid IP:** Ignores the line and returns `None`.

```python
assert parser.parse(invalid_ip_log_line) is None

```