# Known Limitations

## Correlation Scalability

The current correlation engine evaluates eligible
events from a configured starting timestamp.

The reference service configuration supports a maximum
of 100,000 events per evaluation cycle.

The standalone Python default remains 50,000 events.

Processing time and memory consumption increase as
the eligible dataset grows.

## Storage

SQLite is used for local event and incident storage.
Distributed database deployment has not been evaluated.

## Detection Coverage

Detection is based on predefined rules and correlation
scenarios. Adaptive behavioral detection is outside
the scope of this release.

## Experimental Evaluation

The reported detection metrics were obtained from
controlled scenarios and synthetic benchmark data.

Production detection accuracy may differ.

## Telemetry

Linux telemetry depends on kernel compatibility,
collector availability and the configured monitoring
environment.

Network upload detections indicate suspected transfer
activity and do not independently confirm data loss.

## Future Development

- Incremental event processing
- Persistent correlation checkpoints
- Sliding correlation windows
- Event retention policies
- Dedicated server infrastructure
- Distributed endpoint monitoring
- Adaptive behavioral detection
