# ClusterFuzzLite build image for the atheris targets in fuzz/.
# Pinned by digest (OpenSSF Scorecard Pinned-Dependencies); Dependabot's
# docker ecosystem does not watch this directory, so bump it by hand.
FROM gcr.io/oss-fuzz-base/base-builder-python:v1@sha256:519fa5a987e08af36052cb26ca80a0e6005b95b8c36acccf858b68a00b24bbd9
COPY . $SRC/lynceus-warden
WORKDIR $SRC/lynceus-warden
COPY .clusterfuzzlite/build.sh $SRC/
