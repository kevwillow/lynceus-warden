-- Drops the per-sighting GPS columns. Every stored coordinate is lost.
ALTER TABLE sightings DROP COLUMN gps_alt;
ALTER TABLE sightings DROP COLUMN gps_lon;
ALTER TABLE sightings DROP COLUMN gps_lat;
