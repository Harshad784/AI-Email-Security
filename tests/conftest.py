import os

# Keep tests independent of any model trained on a developer's machine.
os.environ["MODEL_PATH"] = "disabled"
