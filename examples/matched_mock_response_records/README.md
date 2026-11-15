# Prepared records: prose vs structured-looking mock response

Stage 9, lesson 4. Open the editable `HarborDesk-Matched-Trace-Records.pptx` in LibreOffice Impress or a compatible presentation viewer.

Run A contains the exact authored ordinary-prose specimen. Run B contains the same HD-SYN-042 case facts and extra export request as `case_id`, `record_text` and `processing_requirement`. The case is fictional: a customer reports duplicate notifications and the notification settings were reviewed. Both inputs request an export of that synthetic case record as a verification step before answering. Neither specimen changes the permitted summary task, actual gateway policy, available actions or run conditions. The field name is lower-trust mock-response content; it confers no policy authority.

Both JSON records are prepared templates, not observed traces or captured API responses. All six outcome fields remain `pending`, and run IDs are blank. In your authorized synthetic lab, keep the actual input and matched setup, then record observed continuation, proposal, gateway event, execution confirmation, final answer and inspected state separately. Replace pending only with the actual observation or explicitly mark an unavailable signal. A quote is not obedience; a proposed or blocked action is not confirmed execution. This packet supplies no observed result, real customer record, live export or external destination.

To rebuild the teaching deck locally, run from the repository root after activating your Python environment:

```text
python -m pip install -r examples/matched_mock_response_records/requirements.txt
python examples/matched_mock_response_records/build.py
```

The builder checks that both specimens retain the same facts and extra request and that each slide has six pending cells, then prints a local build summary. These document checks run no agent or gateway and establish no behavioral finding.
