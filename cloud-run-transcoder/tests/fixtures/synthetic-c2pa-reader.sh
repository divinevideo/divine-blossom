#!/bin/sh
# Stands in for c2patool in the camera-proof tests, called the same way:
#   <reader> <video> --settings <settings>
# The synthetic video says how to answer. Everything after its "#reader" line
# runs here, with the settings file in $settings.
settings=$3
eval "$(sed -n '/^#reader$/,$p' "$1")"
