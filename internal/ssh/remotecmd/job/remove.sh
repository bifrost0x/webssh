# remove: delete the directory of a job that ended.
case $1 in webssh-job-*) ;; *) exit 2 ;; esac
rm -rf -- "${base:?}/$1"
