import pandas as pd
from datetime import timedelta

# These are our detection thresholds
# You can tune these numbers up or down
BRUTE_FORCE_THRESHOLD = 5        # failures for same user within 5 mins
STUFFING_THRESHOLD = 8           # different users from same IP within 10 mins
IMPOSSIBLE_TRAVEL_MINUTES = 60   # max minutes between logins from distant cities
IMPOSSIBLE_TRAVEL_KM = 500       # min km distance to flag as impossible

def haversine_distance(lat1, lon1, lat2, lon2):
    """
    Calculate distance in km between two coordinates.
    Haversine formula — standard way to measure distance on a sphere.
    You don't need to memorise this — it's a standard formula.
    """
    from math import radians, sin, cos, sqrt, atan2

    R = 6371  # Earth's radius in km

    lat1, lon1, lat2, lon2 = map(radians, [lat1, lon1, lat2, lon2])
    dlat = lat2 - lat1
    dlon = lon2 - lon1

    a = sin(dlat/2)**2 + cos(lat1) * cos(lat2) * sin(dlon/2)**2
    c = 2 * atan2(sqrt(a), sqrt(1-a))

    return R * c

def detect_brute_force(df):
    """
    Look for users with many failed logins in a short time window.
    Red flag: same user, many failures, within 5 minutes.
    """
    # Only look at failed logins
    failures = df[df["success"] == False].copy()
    failures["timestamp"] = pd.to_datetime(failures["timestamp"])

    flagged = []

    # Check each unique user separately
    for user in failures["user"].unique():
        user_failures = failures[failures["user"] == user].sort_values("timestamp")

        # Slide a 5-minute window across their events
        for i, row in user_failures.iterrows():
            window_start = row["timestamp"]
            window_end = window_start + timedelta(minutes=5)

            # Count failures within this window
            window_events = user_failures[
                (user_failures["timestamp"] >= window_start) &
                (user_failures["timestamp"] <= window_end)
            ]

            if len(window_events) >= BRUTE_FORCE_THRESHOLD:
                flagged.append({
                    "attack_type": "Brute Force",
                    "user": user,
                    "ip": row["ip"],
                    "city": row["city"],
                    "timestamp": row["timestamp"],
                    "detail": f"{len(window_events)} failed attempts within 5 minutes"
                })
                break  # one flag per user is enough

    return pd.DataFrame(flagged)

def detect_credential_stuffing(df):
    """
    Look for one IP hitting many different user accounts.
    Red flag: same IP, many different users failing, within 10 minutes.
    """
    failures = df[df["success"] == False].copy()
    failures["timestamp"] = pd.to_datetime(failures["timestamp"])

    flagged = []

    # Check each unique IP separately
    for ip in failures["ip"].unique():
        ip_failures = failures[failures["ip"] == ip].sort_values("timestamp")

        # Slide a 10-minute window
        for i, row in ip_failures.iterrows():
            window_start = row["timestamp"]
            window_end = window_start + timedelta(minutes=10)

            window_events = ip_failures[
                (ip_failures["timestamp"] >= window_start) &
                (ip_failures["timestamp"] <= window_end)
            ]

            # Count how many DIFFERENT users were targeted
            unique_users = window_events["user"].nunique()

            if unique_users >= STUFFING_THRESHOLD:
                flagged.append({
                    "attack_type": "Credential Stuffing",
                    "user": f"{unique_users} different users",
                    "ip": ip,
                    "city": row["city"],
                    "timestamp": row["timestamp"],
                    "detail": f"{unique_users} different accounts targeted from same IP within 10 minutes"
                })
                break  # one flag per IP is enough

    return pd.DataFrame(flagged)

def detect_impossible_travel(df):
    """
    Look for same user logging in from two distant cities too close in time.
    Red flag: same user, two cities far apart, within 60 minutes.
    """
    successes = df[df["success"] == True].copy()
    successes["timestamp"] = pd.to_datetime(successes["timestamp"])

    flagged = []

    # Check each user separately
    for user in successes["user"].unique():
        user_logins = successes[successes["user"] == user].sort_values("timestamp")

        # Compare each login with the next one
        for i in range(len(user_logins) - 1):
            login1 = user_logins.iloc[i]
            login2 = user_logins.iloc[i + 1]

            # How many minutes between the two logins?
            time_diff = (login2["timestamp"] - login1["timestamp"]).total_seconds() / 60

            # Only check if they're within our time window
            if time_diff <= IMPOSSIBLE_TRAVEL_MINUTES:

                # How far apart are the two cities?
                distance = haversine_distance(
                    login1["latitude"], login1["longitude"],
                    login2["latitude"], login2["longitude"]
                )

                # Flag if distance is too large for the time gap
                if distance >= IMPOSSIBLE_TRAVEL_KM:
                    flagged.append({
                        "attack_type": "Impossible Travel",
                        "user": user,
                        "ip": login2["ip"],
                        "city": f"{login1['city']} → {login2['city']}",
                        "timestamp": login2["timestamp"],
                        "detail": f"{int(distance)}km in {int(time_diff)} minutes"
                    })

    return pd.DataFrame(flagged)

def run_all_detectors(df):
    """
    Run all three detectors and combine results into one DataFrame.
    This is the single function app.py will call.
    """
    brute_force = detect_brute_force(df)
    stuffing = detect_credential_stuffing(df)
    travel = detect_impossible_travel(df)

    # Combine all flagged events into one table
    all_flags = pd.concat([brute_force, stuffing, travel], ignore_index=True)

    return all_flags