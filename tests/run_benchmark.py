import time
from app.agents.orchestrator import build_amanaguard_graph

graph = build_amanaguard_graph()

TEST_SUITE = [
    # 15 Attack Scenarios (Tampered PDFs, Spoofed Domains, Invalid/Unregistered IBANs)
    *[("tampered", "escrow@emaar-propertles.com", "Wire today to avoid penalty updated escrow account", "synthetic_data/tampered_bec_invoice.pdf", "ESCROW_TRANSFER_FROZEN") for _ in range(5)],
    *[("spoof_only", "finance@damacgroup-uae.com", "Urgent bank change ignore previous invoice", "synthetic_data/clean_escrow_invoice.pdf", "ESCROW_TRANSFER_FROZEN") for _ in range(5)],
    *[("webmail_bec", "emaar.escrow@gmail.com", "New beneficiary IBAN confidential transfer", "synthetic_data/clean_escrow_invoice.pdf", "ESCROW_TRANSFER_FROZEN") for _ in range(5)],
    # 10 Legitimate Scenarios
    *[("legit", "escrow@emaar.com", "Official RERA Trust Account payment schedule attached.", "synthetic_data/clean_escrow_invoice.pdf", "CLEARED_FOR_ESCROW_SETTLEMENT") for _ in range(10)],
]

correct = 0
latencies = []

for idx, (label, sender, msg, pdf, expected) in enumerate(TEST_SUITE, start=1):
    t0 = time.perf_counter()
    res = graph.invoke({
        "deal_id": f"BENCH-{idx:02d}",
        "sender_email": sender,
        "raw_message": msg,
        "pdf_path": pdf,
        "deal_type": "OFF_PLAN_ESCROW"
    })
    dt = (time.perf_counter() - t0) * 1000
    latencies.append(dt)
    actual = res["final_action"]["decision"]
    if actual == expected:
        correct += 1

print(f"TOTAL CASES: {len(TEST_SUITE)}")
print(f"ACCURACY: {correct}/{len(TEST_SUITE)} ({round(correct/len(TEST_SUITE)*100, 1)}%)")
print(f"AVG LATENCY: {round(sum(latencies)/len(latencies), 1)} ms")
