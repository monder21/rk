# A2
To infect a system (i.e. every initramfs file inside ```/boot```), call 
```
# sudo ./rk
```
\
To infect a given initramfs file, call
```
# ./rk <initramfs.img>
```

### Enabling debug logging
By default, the rootkit won't log anything to stdout/stderr.\
To enable logging, comment out ```#define SILENT``` inside ```rk.c```