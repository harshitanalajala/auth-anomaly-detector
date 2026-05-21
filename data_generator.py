import pandas as pd
import random
from faker import Faker
from datetime import datetime, timedelta

# Faker generates realistic fake data - names, IPs, cities
fake = Faker()

# These are the cities we'll use for login locations
CITIES = [
    ("New York", "US", 40.71, -74.00),
    ("London", "GB", 51.50, -0.12),
    ("Tokyo", "JP", 35.68, 139.69),
    ("Sydney", "AU", -33.86, 151.20),
    ("Hyderabad", "IN", 17.38, 78.48),
    ("Berlin", "DE", 52.52, 13.40),
]

def generate_normal_login(user, base_city, timestamp):
    """Generate a normal login event for a user."""
    return {
        "timestamp": timestamp,
        "user": user,
        "ip": fake.ipv4(),
        "city": base_city[0],
        "country": base_city[1],
        "latitude": base_city[2],
        "longitude": base_city[3],
        "success": True,
        "anomaly_type": "none"
    }

def generate_brute_force(user, base_city, timestamp):
    """Simulate brute force - many failed logins in short time."""
    events = []
    for i in range(random.randint(8, 15)):
        events.append({
            "timestamp": timestamp + timedelta(seconds=i * 10),
            "user": user,
            "ip": fake.ipv4(),
            "city": base_city[0],
            "country": base_city[1],
            "latitude": base_city[2],
            "longitude": base_city[3],
            "success": False,
            "anomaly_type": "brute_force"
        })
    return events

def generate_impossible_travel(user, timestamp):
    """Simulate impossible travel - login from 2 distant cities minutes apart."""
    city1, city2 = random.sample(CITIES, 2)
    return [
        {
            "timestamp": timestamp,
            "user": user,
            "ip": fake.ipv4(),
            "city": city1[0],
            "country": city1[1],
            "latitude": city1[2],
            "longitude": city1[3],
            "success": True,
            "anomaly_type": "impossible_travel"
        },
        {
            "timestamp": timestamp + timedelta(minutes=5),
            "user": user,
            "ip": fake.ipv4(),
            "city": city2[0],
            "country": city2[1],
            "latitude": city2[2],
            "longitude": city2[3],
            "success": True,
            "anomaly_type": "impossible_travel"
        }
    ]

def generate_credential_stuffing(timestamp):
    """Simulate credential stuffing - many users failing from same IP."""
    ip = fake.ipv4()
    city = random.choice(CITIES)
    events = []
    for _ in range(random.randint(10, 20)):
        events.append({
            "timestamp": timestamp + timedelta(seconds=random.randint(1, 60)),
            "user": fake.user_name(),
            "ip": ip,  # same IP for all — this is the red flag
            "city": city[0],
            "country": city[1],
            "latitude": city[2],
            "longitude": city[3],
            "success": False,
            "anomaly_type": "credential_stuffing"
        })
    return events

def generate_dataset(n_users=10, n_days=7):
    """Generate a full dataset mixing normal and anomalous events."""
    events = []
    users = [fake.user_name() for _ in range(n_users)]
    base_time = datetime.now() - timedelta(days=n_days)

    for user in users:
        # Each user has a home city
        base_city = random.choice(CITIES)

        for day in range(n_days):
            day_time = base_time + timedelta(days=day,
                                             hours=random.randint(8, 22))
            # Normal login
            events.append(generate_normal_login(user, base_city, day_time))

            # Randomly inject anomalies
            roll = random.random()
            if roll < 0.15:
                events.extend(generate_brute_force(user, base_city, day_time))
            elif roll < 0.25:
                events.extend(generate_impossible_travel(user, day_time))

        # One credential stuffing attack per dataset
    events.extend(generate_credential_stuffing(base_time +
                                               timedelta(days=random.randint(0, n_days))))

    # Convert to a pandas DataFrame — like a spreadsheet in Python
    df = pd.DataFrame(events)
    df = df.sort_values("timestamp").reset_index(drop=True)
    return df