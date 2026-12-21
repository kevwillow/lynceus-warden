-- Where the scanner was when it heard a device: one GPS fix per sighting.
--
-- Filled only while "Record GPS with every sighting" is on (web UI, settings
-- page; off by default) and Kismet has a GPS fix. The coordinates are the
-- RECEIVER's position, not the observed device's. Kept, like the sighting
-- itself, for sightings_retention_days (default: forever), so turning it on
-- builds a log of the operator's own movements. The settings page can clear
-- every stored coordinate.
--
-- Used by the case file (sightings.csv and its places table) and the
-- whole-database export, so a record can show "this device was near me here,
-- and here, and here".

ALTER TABLE sightings ADD COLUMN gps_lat REAL;
ALTER TABLE sightings ADD COLUMN gps_lon REAL;
ALTER TABLE sightings ADD COLUMN gps_alt REAL;
