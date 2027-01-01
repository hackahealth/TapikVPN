/* Copyright (c) 2026 yaghoob tayyebi. SPDX-License-Identifier: MIT */
#include "Profile.h"
#include <arpa/inet.h>
#include <stdint.h>
#include <string.h>

static int decimal(const char *s, unsigned low, unsigned high) {
    unsigned v=0;
    if (!*s || (s[0]=='0' && s[1])) return 0;
    for (; *s; ++s) {
        if (*s<'0' || *s>'9' || v>high/10) return 0;
        v=v*10+(unsigned)(*s-'0');
        if (v>high) return 0;
    }
    return v>=low;
}
static int ip(const char *s, int af) {
    unsigned char tmp[16]; return inet_pton(af,s,tmp)==1;
}
static int endpoint(const char *s) {
    char h[254]; const char *colon=strrchr(s,':');
    if (!colon || !decimal(colon+1,1,65535)) return 0;
    size_t n=(size_t)(colon-s);
    if (!n || n>=sizeof h) return 0;
    memcpy(h,s,n); h[n]=0;
    if (*h=='[' && h[n-1]==']') {
        h[n-1]=0; return ip(h+1,AF_INET6);
    }
    if (!strcmp(h,"YOUR-SERVER-ADDRESS")) return 0;
    if (ip(h,AF_INET)) return 1;
    size_t label=0; int hostname=0;
    for (size_t i=0;i<n;++i) {
        int v=h[i]; int letter=(v>='a'&&v<='z')||(v>='A'&&v<='Z');
        if (v=='.') {
            if (!label || h[i-1]=='-') return 0;
            label=0; continue;
        }
        if (!letter && !(v>='0'&&v<='9') && !(v=='-' && label)) return 0;
        if (++label>63) return 0;
        if (letter) hostname=1;
    }
    return label && h[n-1]!='-' && hostname;
}
static int key(const char *s) {
    static const char a[]="ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    if (strlen(s)!=44 || s[43]!='=') return 0;
    int nonzero=0;
    for (unsigned i=0; i<43; ++i) {
        const char *p=strchr(a,s[i]);
        if (!p || (i==42 && (p-a)%4)) return 0;
        if (p!=a) nonzero=1;
    }
    return nonzero;
}
static int allowed(int id, char *s) {
    if (id==TAP_PRIVATE || id==TAP_PUBLIC) return key(s);
    if (id==TAP_ADDRESS) {
        char *slash=strchr(s,'/');
        if (!slash || strcmp(slash,"/32")) return 0;
        *slash=0; int ok=ip(s,AF_INET); *slash='/'; return ok;
    }
    if (id==TAP_DNS) return ip(s,AF_INET) || ip(s,AF_INET6);
    if (id==TAP_MTU) return decimal(s,1280,65535);
    if (id==TAP_ROUTES) return !strcmp(s,"0.0.0.0/0, ::/0");
    if (id==TAP_ENDPOINT) return endpoint(s);
    return id==TAP_KEEPALIVE && decimal(s,0,65535);
}
static char *trim(char *s) {
    while (*s==' ' || *s=='\t') ++s;
    char *e=s+strlen(s);
    while (e>s && (e[-1]==' ' || e[-1]=='\t')) *--e=0;
    return s;
}
int tapik_profile_field(const unsigned char *data, size_t length, int field,
                        char *out, size_t capacity) {
    static const char *names[]={"PrivateKey","Address","DNS","MTU","PublicKey","AllowedIPs","Endpoint","PersistentKeepalive"};
    if (!out || !capacity) return 0;
    out[0]=0;
    if (!data || !length || length>16384 || field<0 || field>=TAP_FIELDS || capacity<256) return 0;
    size_t start=0, selected_offset=0, selected_len=0; unsigned seen=0, sec=0;
    while (start<length) {
        size_t end=start;
        while (end<length && data[end]!='\n') ++end;
        size_t n=end-start;
        if (n && data[start+n-1]=='\r') --n;
        if (n>1024 || memchr(data+start,0,n)) return 0;
        char line[1025]; memcpy(line,data+start,n); line[n]=0;
        size_t original=start; start=end+1;
        char *s=trim(line);
        if (!*s || *s=='#') continue;
        for (const char *v=s; *v; ++v) if ((unsigned char)*v<32 && *v!='\t') return 0;
        if (!strcmp(s,"[Interface]") && !sec) { sec=1; continue; }
        if (!strcmp(s,"[Peer]") && sec==1) { sec=2; continue; }
        char *eq=strchr(s,'='); if (!eq) return 0;
        *eq=0; char *k=trim(s), *value=trim(eq+1);
        int i=0; for (;i<TAP_FIELDS;++i) if (!strcmp(k,names[i])) break;
        if (i==TAP_FIELDS || sec!=(unsigned)(i<TAP_PUBLIC?1:2) ||
            (seen&(1u<<i)) || strlen(value)>=256 || !allowed(i,value)) return 0;
        seen|=1u<<i;
        if (i==field) {
            selected_offset=original+(size_t)(value-line);
            selected_len=strlen(value);
        }
    }
    if ((seen&127u)!=127u || sec!=2) return 0;
    memcpy(out,data+selected_offset,selected_len); out[selected_len]=0;
    return 1;
}
