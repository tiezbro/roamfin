package contract

import "syscall"

func cacheChangeTime(st *syscall.Stat_t) syscall.Timespec { return st.Ctimespec }
