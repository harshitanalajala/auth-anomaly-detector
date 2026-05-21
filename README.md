# 🔐 Auth Log Anomaly Detector

AI-powered authentication log analyser that detects suspicious 
login patterns and explains them using Claude.

## What it does
- Generates synthetic login events across 6 global cities
- Detects 3 real-world attack patterns:
  - Brute Force — repeated failures against one account
  - Credential Stuffing — many accounts targeted from one IP
  - Impossible Travel — same user in two distant cities within minutes
- On-demand AI analysis of each anomaly via Claude
- Interactive dashboard with filters and charts

## Tech stack
- Python
- Pandas — log data processing
- Faker — synthetic data generation  
- Anthropic Claude API — anomaly explanation
- Streamlit — dashboard UI

## How to run locally
1. Clone this repo
2. Create virtual environment: python -m venv venv
3. Activate: source venv/bin/activate
4. Install: pip install -r requirements.txt
5. Add API key to .env: ANTHROPIC_API_KEY=your_key
6. Run: streamlit run app.py

## What I learned
- Rule-based anomaly detection with time windows
- Geospatial distance calculation (Haversine formula)
- Prompt engineering with structured security data
- On-demand AI analysis patterns
- Streamlit caching and session state