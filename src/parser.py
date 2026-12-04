# Create a function to parse the event log and return a list of events. 
import csv

# Create a function to load events from a CSV file and return a list of event IDs.
def load_events(file_path):
    events = []
    # Open the CSV file and read its contents.
    with open(file_path, 'r') as file:
        reader = csv.DictReader(file)
        # Loop through each row in the CSV file and append the event ID to the events list.
        for row in reader:
            events.append(int(row['event_id']))
    # Return the list of event IDs.
    return events

