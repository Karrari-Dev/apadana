package wgpolicykernel

const capturedTC61WGQdisc = `[{"kind":"htb","handle":"1:","root":true,"refcnt":2,"options":{"r2q":10,"default":"0xffff","direct_packets_stat":0,"direct_qlen":64}},{"kind":"ingress","handle":"ffff:","parent":"ffff:fff1","options":{}}]`
const capturedTC61IFBQdisc = `[{"kind":"htb","handle":"1:","root":true,"refcnt":2,"options":{"r2q":10,"default":"0xffff","direct_packets_stat":0,"direct_qlen":64}}]`
const capturedTC61Ingress = `[{"protocol":"all","pref":1,"kind":"matchall","chain":0},{"protocol":"all","pref":1,"kind":"matchall","chain":0,"options":{"handle":1,"not_in_hw":true,"actions":[{"order":1,"kind":"mirred","mirred_action":"redirect","direction":"egress","to_dev":"apdi0090fe853c","control_action":{"type":"stolen"},"index":1,"ref":1,"bind":1}]}}]`
