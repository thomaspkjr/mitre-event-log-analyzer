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

# Generate an HTML report based on the detected alerts and save it to a specified output file with colors based on severity levels.
def generate_html_report(alerts, output_file):
    # Open the output file in write mode and write the HTML report header and details of each alert.
    with open(output_file, "w") as file:
        # Write the HTML report header.
        file.write("""
        <html>
        <head>
        <title>Security Analysis Report</title>
        </head>
        <body style="font-family: Arial, sans-serif;">
        <h1>Security Analysis Report</h1>
        <hr>
        """)

        # Write the details of each alert in the report.
        for alert in alerts:
            # Determine the color based on severity level.
            if alert['Severity'] == "High":
                color = "red"
            elif alert['Severity'] == "Medium":
                color = "orange"
            else:
                color = "green"

            file.write(f"<div style='border:1px solid black;"f"padding:10px;"f"margin:10px;"f"background-color:#f8f8f8; color:{color};'>\n")
            file.write(f"<h2>Alert: {alert['Event name']}</h2>\n")
            file.write(f"<p><strong>Tactic:</strong> {alert['Tactic']}</p>\n")
            file.write(f"<p><strong>Tactic Name:</strong> {alert['Tactic name']}</p>\n")
            file.write(f"<p><strong>Severity:</strong> {alert['Severity']}</p>\n")
            file.write(f"<p><strong>Count:</strong> {alert['Count']}</p>\n")
            file.write("<hr>\n")
            file.write("</div>\n")
        
        # Write the HTML report footer.
        file.write("</body>\n</html>\n")

    # Print a message indicating that the report has been generated and specify the output file name.
    print(f"HTML report generated: {output_file}")