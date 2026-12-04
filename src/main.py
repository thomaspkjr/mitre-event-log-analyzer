# import the necessary modules
from parser import load_events
from mitre_mapper import get_mitre_mapping
from detector import detect_malicious_events
from report_generator import generate_report

# Create a function to process the events and return a list of mapped events.
def main(file_path):
    # Load the events from the CSV file.
    event_ids = load_events(file_path)
    # Detect malicious events and return a list of alerts.
    alerts = detect_malicious_events(event_ids)
    # Generate a report based on the detected alerts and save it to a text file.
    generate_report(alerts, "../reports/security_report.txt")
    # Loop through each event ID and get the corresponding MITRE mapping.
    mapped_events = []
    for event_id in event_ids:
        mapping = get_mitre_mapping(event_id)
        mapped_events.append(mapping)
    # Return the list of mapped events.
    return mapped_events, alerts

# If this script is run directly, execute the main function and print the results.
if __name__ == "__main__":
    file_path = "../sample.logs/sample.csv"
    event_ids = load_events(file_path)
    mapped_events, alerts = main(file_path)
    # Print the detected alerts.
    print("\nDetected Alerts:\n")
    # Loop through each alert and print its details.
    for alert in alerts:
        print(f"Alert: {alert['Event name']}")
        print(f"Tactic: {alert['Tactic']}")
        print(f"Tactic Name: {alert['Tactic name']}")
        print(f"Severity: {alert['Severity']}")
        print(f"Count: {alert['Count']}")
        print("-" * 40)
