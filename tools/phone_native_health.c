#define _POSIX_C_SOURCE 200809L
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/resource.h>
#include <time.h>
#include <unistd.h>

static double mono(void) {
    struct timespec t;
    if (clock_gettime(CLOCK_MONOTONIC, &t)) { perror("clock"); exit(2); }
    return t.tv_sec + t.tv_nsec / 1e9;
}
static int report(const char *dir, const char *mode, double dt, double gap, unsigned n) {
    char dst[4096], tmp[4096]; struct rusage r;
    if (snprintf(dst,sizeof dst,"%s/native_health.json",dir) >= (int)sizeof dst ||
        snprintf(tmp,sizeof tmp,"%s/native_health.tmp",dir) >= (int)sizeof tmp) return 2;
    if (getrusage(RUSAGE_SELF,&r)) return 2;
    FILE *f=fopen(tmp,"w"); if (!f) return 2;
    int bad=fprintf(f,"{\"mode\":\"%s\",\"pid\":%ld,\"samples\":%u,\"elapsed_s\":%.3f,\"max_gap_s\":%.3f,\"peak_rss_kib\":%ld,\"cpu_s\":%.6f}\n",mode,(long)getpid(),n,dt,gap,r.ru_maxrss,r.ru_utime.tv_sec+r.ru_stime.tv_sec+(r.ru_utime.tv_usec+r.ru_stime.tv_usec)/1e6)<0;
    if (fclose(f)) bad=1;
    return bad || rename(tmp,dst) ? 2 : 0;
}
int main(int argc,char **argv) {
    if (argc!=3) { fputs("usage: native_health STATE_DIR SECONDS(0..120)\n",stderr); return 2; }
    char *end; errno=0; long seconds=strtol(argv[2],&end,10);
    if(errno||end==argv[2]||*end||seconds<0||seconds>120) return 2;
    char path[4096];
    if(snprintf(path,sizeof path,"%s/native_health.lock",argv[1]) >= (int)sizeof path) return 2;
    int fd=open(path,O_CREAT|O_RDWR|O_NOFOLLOW,0600);
    if(fd<0) return 2;
    if(flock(fd,LOCK_EX|LOCK_NB)) {close(fd);return 75;}
    double start=mono(),last=start,maxgap=0;unsigned n=0;
    for(;;) {
        double now=mono(),dt=now-start,gap=now-last;
        if(gap>maxgap) maxgap=gap;
        int done=dt>=seconds;
        if(report(argv[1],done?"DONE":"RUNNING",dt,maxgap,++n)) {close(fd);return 2;}
        if(done) break;
        last=now; double delay=seconds-dt; if(delay>5) delay=5;
        struct timespec t={(time_t)delay,(long)((delay-(time_t)delay)*1e9)},rem;
        while(nanosleep(&t,&rem)) {if(errno!=EINTR){close(fd);return 2;}t=rem;}
    }
    close(fd);return maxgap>10?3:0;
}
