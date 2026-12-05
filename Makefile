.PHONY: test lint install clean demo

test:
	python3 -m pytest tests/ -v --tb=short

coverage:
	python3 -m pytest tests/ -v --cov=threat_hunting --cov-report=term-missing

lint:
	python3 -m flake8 src/ tests/ --max-line-length=120

install:
	pip install -e .

demo:
	python3 -m threat_hunting demo -o demo_report.html

clean:
	rm -rf __pycache__ .pytest_cache *.db
	find . -name __pycache__ -type d -exec rm -rf {} +
