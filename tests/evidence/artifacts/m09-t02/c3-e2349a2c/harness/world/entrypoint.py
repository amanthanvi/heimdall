#!/usr/bin/env python3
import sys
from pathlib import Path

# Isolated Python ignores PYTHONPATH and the shell's working directory.
sys.path.insert(0, str(Path(__file__).resolve().parent))
from gateway import main

sys.exit(main(Path(sys.argv[1]), sys.argv[2:]))
