#!/bin/sh

git log --pretty="- %h %as %s" > ChangeLog
