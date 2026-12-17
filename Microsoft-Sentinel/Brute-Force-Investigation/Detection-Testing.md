Brute-Force Detection Testing
Objective
Evaluate a KQL detection designed to identify 20 or more failed authentication attempts against one account from the same source IP within a fixed 10-minute interval.

Test Environment
Platform: Microsoft Defender Advanced Hunting
Language: Kusto Query Language (KQL)
Data source: Synthetic authentication events
Detection threshold: 20 failures
Time window: 10 minutes
Test Results
Test	Input	Expected	Actual	Status
Positive	25 failed sign-ins	Detection	25 detected	Pass
Negative	15 failed sign-ins	No detection	No results	Pass
False-positive scenario	25 legitimate-user failures	Detection	25 detected	Pass
Findings
The detection successfully identified authentication activity exceeding the configured threshold.

It also correctly excluded activity below the threshold.

However, the detection triggered when the simulated activity was labelled as legitimate user behaviour.

This demonstrates that authentication failure counts alone cannot establish malicious intent.

Detection Limitations
Fixed 10-minute bins may miss attacks spanning bin boundaries.
Repeated failures may result from legitimate authentication problems.
Additional authentication context is required.
The detection has not been validated against production telemetry.
No live Sentinel analytics rule has been deployed.
Recommended Improvements
Analyse authentication failure codes.
Investigate successful sign-ins following repeated failures.
Review MFA and Conditional Access outcomes.
Compare source IPs and devices against expected user behaviour.
Test the detection against additional attack patterns.
Conclusion
The KQL detection passed three controlled tests using synthetic authentication events.

Further validation is required before production deployment.
<img width="1447" height="2268" alt="image" src="https://github.com/user-attachments/assets/0620ebf5-bad6-42dc-a7d6-5667dc3a48f1" />
