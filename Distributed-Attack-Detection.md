# Improving Brute-Force Detection: Distributed Authentication Attempts

## Objective

Identify a limitation in a threshold-based KQL detection and
improve its ability to identify authentication failures
distributed across multiple source IP addresses.

## Environment

- Microsoft Defender Advanced Hunting
- Kusto Query Language (KQL)
- Synthetic authentication telemetry
- Detection threshold: 20 failures within a fixed 10-minute interval

## Initial Detection Limitation

The original detection grouped failed authentication attempts
by username, source IP address and time interval.

A simulated scenario generated 30 failed attempts against one
account from three different IP addresses.

Each IP generated 10 failures.

**Result:** The original detection returned no results.

## Improved Detection Logic

```kql
range Attempt from 1 to 30 step 1
| extend
    TimeGenerated = datetime(2026-12-21 09:00:00) + (Attempt * 10s),
    UserPrincipalName = "mary.jones@contoso.com",
    IPAddress = strcat("192.0.2.", tostring(50 + (Attempt % 3))),
    ResultType = "50126"
| where ResultType == "50126"
| summarize
    FailedAttempts = count(),
    SourceIPCount = dcount(IPAddress),
    SourceIPs = make_set(IPAddress)
    by UserPrincipalName, bin(TimeGenerated, 10m)
| where FailedAttempts >= 20
| sort by FailedAttempts desc
```

## Test Results

| Metric | Result |
|---|---|
| Failed authentication attempts | 30 |
| Distinct source IP addresses | 3 |
| Original detection | No results |
| Improved detection | 30 failures detected |

## Security Analysis

The improved query correlates failed authentication attempts
against the same account across multiple source IP addresses.

This addresses a limitation of the original per-IP threshold
when password-guessing attempts are distributed.

## Limitations

- Synthetic data only.
- No confirmed malicious activity.
- Fixed 10-minute bins may miss activity crossing boundaries.
- Legitimate authentication problems may generate similar patterns.
- Distributed password spraying across multiple accounts requires
  additional detection logic.
- No production analytics rule was deployed.

## Lessons Learned

Detection engineering requires more than identifying suspicious
activity. Analysts must test detection gaps, understand false
positives and refine correlation logic.

## Disclaimer

This project uses simulated authentication events for
educational purposes.
