.PHONY: install test lint run build-data train evaluate

install:
	pip install -e ".[dev]"

test:
	pytest -q

lint:
	ruff check .

run:
	uvicorn app.api.main:app --reload

# Merge raw datasets in data/raw into data/processed/merged.csv (see data/README.md)
build-data:
	python scripts/build_dataset.py --raw data/raw --out data/processed/merged.csv

# Train the TF-IDF + logistic regression baseline (fixed seed) and write artifacts/
train:
	python scripts/train_baseline.py --data data/processed/merged.csv

# Evaluate the saved model on the separate Phishing Pot test set
evaluate:
	python scripts/evaluate.py --data data/processed/test_phishing_pot.csv
