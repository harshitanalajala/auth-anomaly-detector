import anthropic
import os
from dotenv import load_dotenv
from pathlib import Path

load_dotenv(dotenv_path=Path(__file__).parent / ".env")

def build_anomaly_prompt(anomaly):
    """
    Build a rich prompt from a single anomaly row.
    anomaly is one row from the flags DataFrame — a dictionary of values.
    """
    return f"""You are a senior identity security analyst.
Analyse this detected authentication anomaly and provide a concise report.

DETECTED ANOMALY:
- Attack Type:  {anomaly['attack_type']}
- User/Target:  {anomaly['user']}
- Source IP:    {anomaly['ip']}
- Location:     {anomaly['city']}
- Time:         {anomaly['timestamp']}
- Detail:       {anomaly['detail']}

Provide your analysis in exactly this structure:

WHAT HAPPENED:
(1-2 sentences explaining the event in plain English)

WHY IT'S SUSPICIOUS:
(1-2 sentences explaining the specific red flags)

RISK LEVEL: (Critical / High / Medium)

RECOMMENDED ACTION:
(2-3 specific, actionable steps the security team should take)
"""

def explain_anomaly(anomaly):
    """
    Send one anomaly to Claude and get back a security analysis.
    anomaly is a dictionary with keys: attack_type, user, ip, city, timestamp, detail
    """
    client = anthropic.Anthropic(api_key=os.getenv("ANTHROPIC_API_KEY"))

    message = client.messages.create(
        model="claude-sonnet-4-20250514",
        max_tokens=400,  # keep responses concise
        messages=[
            {"role": "user", "content": build_anomaly_prompt(anomaly)}
        ]
    )

    return message.content[0].text

def explain_all_anomalies(flags_df):
    """
    Loop through all flagged anomalies and get Claude's explanation for each.
    Returns the same DataFrame with a new 'explanation' column added.
    """
    explanations = []

    for i, row in flags_df.iterrows():
        print(f"Analysing anomaly {i+1} of {len(flags_df)}...")

        # Convert the row to a plain dictionary
        anomaly = row.to_dict()

        # Get Claude's explanation
        explanation = explain_anomaly(anomaly)
        explanations.append(explanation)

    # Add explanations as a new column
    flags_df = flags_df.copy()
    flags_df["explanation"] = explanations

    return flags_df