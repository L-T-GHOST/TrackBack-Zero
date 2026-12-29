-- Short description of an enrichment event (destination, name or path). Never command lines or values.
ALTER TABLE TelemetryEvent ADD COLUMN detail TEXT;
