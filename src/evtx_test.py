from Evtx.Evtx import Evtx

with Evtx("../sample.logs/test_security.evtx") as evtx:

    for record in evtx.records():

        print(record.xml())

        break