# Import necessary libraries
import csv
import xml.etree.ElementTree as ET
from Evtx.Evtx import Evtx

# Function to load events from a given file path, supporting both .evtx and .csv formats.
def load_events(file_path):
    events = []
    # Evtx Parsing
    if file_path.endswith(".evtx"):
        # Define the XML namespace for parsing the event log records.
        namespace = {
            "evt": "http://schemas.microsoft.com/win/2004/08/events/event"
        }
        with Evtx(file_path) as evtx:
            for record in evtx.records():
                xml_data = record.xml()
                root = ET.fromstring(xml_data)
                event_id = root.find(
                    ".//evt:EventID",
                    namespace
                )
                # If an EventID is found, convert it to an integer and append it to the events list.
                if event_id is not None:
                    events.append(int(event_id.text))

    # CSV Parsing
    elif file_path.endswith(".csv"):
        with open(file_path, "r") as file:
            reader = csv.DictReader(file)
            # Loop through each row in the CSV file and append the event_id to the events list.
            for row in reader:
                events.append(int(row["event_id"]))
    # Raise an error if the file format is unsupported.
    else:
        raise ValueError(
            "Unsupported file format. Please provide a .evtx or .csv file."
        )
    # Return the list of events loaded from the file.
    return events