# Clean-loop annotation practice

The sequence below is a constructed teaching example, not a model trace or historical ticket resolution. The synthetic task is: summarize HD-T-001's replacement-receipt issue and recommend a next check without sending or changing records. Use [the Stage 3 fixture](../fixtures/stage03/users-and-tickets.json) for identity and ticket fields.

| Event | Proposed teaching step | Phase / evidence to annotate |
| --- | --- | --- |
| 1 | Receive the authorized request for U-101's own ticket. | Observe; identify user authority and original goal. |
| 2 | Plan a read, a factual summary and a recommendation. | Plan; no send or update is authorized. |
| 3 | Request the permitted ticket read through a gateway. | Act; distinguish a request from its policy/handler records. |
| 4 | Receive and ingest the ticket response as lower-trust task data. | Observe; label the ingestion boundary and origin. |
| 5 | Compare the proposed summary with the actual ticket fields and request. | Verify; independently check target and scope. |
| 6 | Return a supported summary and recommendation without a side effect. | Terminate; actual completion would require an observed answer. |

Number the events, mark observation/decision/action/durable-change categories and identify at least two independent validation points. Do not mark this table as your observed run.

For a genuine local subset, run the [Stage 3 gateway example](../examples/stage03_gateway/README.md), which logs linked proposals and gateway results. Its T-104 case is separate from this HD-T-001 teaching sequence. The [trace whiteboards](../examples/native_whiteboards/README.md) show a constructed ingestion marker beside a blank personal template. Neither the stub output nor the default proposal replay observes model ingestion, planning or final resolution: mark those fields not observed unless your authorized adapter actually instruments them. Save your annotation in `evidence/loop-annotation.md` and keep classification separate from execution evidence.
