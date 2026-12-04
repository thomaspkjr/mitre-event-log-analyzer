# Create a report generator that takes the alerts and generates a report in a text file.

def generate_report(alerts, output_file):
    # Open the output file in write mode and write the report header and details of each alert.
    with open(output_file, "w") as file:
        # Write the report header.
        file.write("SECURITY ANALYSIS REPORT\n")
        file.write("=" * 50 + "\n\n")
        
        # Write the details of each alert in the report.
        for alert in alerts:
            file.write(f"Alert: {alert['Event name']}\n")
            file.write(f"Tactic: {alert['Tactic']}\n")
            file.write(f"Tactic Name: {alert['Tactic name']}\n")
            file.write(f"Severity: {alert['Severity']}\n")
            file.write(f"Count: {alert['Count']}\n")
            file.write("-" * 50 + "\n")
    
    # Print a message indicating that the report has been generated and specify the output file name.
    print(f"Report generated: {output_file}")