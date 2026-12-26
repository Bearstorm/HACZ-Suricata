import runpy
from pathlib import Path
resolve = runpy.run_path(str(Path(__file__).with_name("language-v013.py")))["resolve"]
assert resolve() == "en"
assert resolve("auto", "sk-SK, en;q=0.8") == "sk"
assert resolve("auto", "en-US,sk;q=0.5") == "en"
assert resolve("auto", "de-DE,cs;q=0.8") == "en"
assert resolve("auto", "en;q=0.2,sk;q=0.9") == "sk"
assert resolve("auto", "sk;q=0,en;q=1") == "en"
assert resolve("auto", "sk;q=invalid,en") == "en"
assert resolve("en", "sk") == "en"
assert resolve("sk", "en") == "sk"
print("HACZ_LANGUAGE_TEST_PASSED")
