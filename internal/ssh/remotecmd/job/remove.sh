# remove: delete the directory of a job that ended or that WebSSH gave
# up, and those of jobs left behind (sweep).
case $1 in webssh-job-*) ;; *) exit 2 ;; esac
rm -rf -- "${base:?}/$1"
private && sweep
exit 0
