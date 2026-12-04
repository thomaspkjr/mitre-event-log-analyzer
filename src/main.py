# import the necessary modules
from parser import load_events
from mitre_mapper import get_mitre_mapping

# Create a function to process the events and return a list of mapped events.
def main(file_path):
    # Load the events from the CSV file.
    event_ids = load_events(file_path)
    mapped_events = []
    # Loop through each event ID and get the corresponding MITRE mapping.
    for event_id in event_ids:
        mapping = get_mitre_mapping(event_id)
        mapped_events.append(mapping)
    # Return the list of mapped events.
    return mapped_events

# Test the main function
if __name__ == "__main__":
    file_path = "../sample.logs/sample.csv"
    mapped_events = main(file_path)
    event_ids = load_events(file_path)
    for event_id, mapping in zip(event_ids, mapped_events):
        print(f"Event ID: {event_id}")
        print(f"Event Name: {mapping['Event name']}")
        print(f"Tactic: {mapping['Tactic']}")
        print(f"Tactic Name: {mapping['Tactic name']}")
        print(f"Severity: {mapping['Severity']}")
        print("-" * 40)
