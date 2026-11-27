# -*- coding: utf-8 -*-
import re
from pathlib import Path

path = Path(__file__).resolve().parents[1] / "src" / "shuangpin_table.h"
text = path.read_text(encoding="utf-8")
keys = re.findall(r'\{"([a-z]{2})",', text)
print("entries", len(keys))
print("sorted", keys == sorted(keys))
print("duplicates", len(keys) - len(set(keys)))
