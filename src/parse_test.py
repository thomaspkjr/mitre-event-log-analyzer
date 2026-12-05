from parser import load_events

events = load_events(
    "../sample.logs/test_security.evtx"
)

print(events[:20])
print(f"Total Events: {len(events)}")