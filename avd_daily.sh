#!/bin/bash

PROC_PATH="/home/blingsec/AVD-spider/"
PROC_NAME="avd_spider.py"
RUN_PROC_COMMAND1="/usr/bin/python3 ${PROC_NAME} -t high-risk -p 8 -s `date -d '1 month ago' "+%Y-%m-%d"`"
RUN_PROC_COMMAND2="/usr/bin/python3 ${PROC_NAME} -t nonvd -p 8 -s `date -d '1 month ago' "+%Y-%m-%d"`"
RUN_PROC_COMMAND3="/usr/bin/python3 ${PROC_NAME} -t nvd -p 8 -s `date -d '1 month ago' "+%Y-%m-%d"`"
# python3 avd_spider.py -t nvd -p 7104 -s 1980-01-18 > ./nvd_all_run.log 2>&1
MAINPID=`ps -ef | grep ${PROC_NAME} | grep -v grep`

# check main program status

if [ ! "$MAINPID" ]; then
        # start program
        cd ${PROC_PATH}
        #echo ${RUN_PROC_COMMAND}
        $RUN_PROC_COMMAND1
        $RUN_PROC_COMMAND2
        $RUN_PROC_COMMAND3
fi

echo "${PROC_NAME} start up"