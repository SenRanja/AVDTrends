#!/bin/bash

PROC_PATH="/home/blingsec/AVD-spider/"
PROC_NAME="avd_spider.py"
RUN_PROC_COMMAND1="/usr/bin/python3 ${PROC_NAME} -t high-risk -p 20 -s `date -d yesterday "+%Y-%m-%d"`"
RUN_PROC_COMMAND2="/usr/bin/python3 ${PROC_NAME} -t nonvd -p 20 -s `date -d yesterday "+%Y-%m-%d"`"
MAINPID=`ps -ef | grep ${PROC_NAME} | grep -v grep`

# check main program status

if [ ! "$MAINPID" ]; then
        # start program
        cd ${PROC_PATH}
        #echo ${RUN_PROC_COMMAND}
        $RUN_PROC_COMMAND1
        $RUN_PROC_COMMAND2
fi

echo "${PROC_NAME} start up"