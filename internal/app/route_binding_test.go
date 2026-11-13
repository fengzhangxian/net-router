package app

import (
 "context"
 "errors"
 "net-router/internal/network"
 "net/netip"
 "sync/atomic"
 "testing"
)

func TestRuleBindingDoesNotFollowReusedName(t *testing.T) {
 s:=fixture()
 rules:=[]RouteRule{{ID:"x",Match:"10.80.0.0/16",Kind:"ip",TargetID:"removed",TargetName:s.Adapters[0].Name,Enabled:true}}
 resolved,warnings:=ResolveRouteRules(s,rules,nil)
 if len(resolved)!=0 || len(warnings)==0 { t.Fatalf("resolved=%v warnings=%v",resolved,warnings) }
}

func TestRuleBackupAndDNSCache(t *testing.T) {
 s:=network.Snapshot{Adapters:[]network.Adapter{{ID:"vpn",Name:"VPN",Up:false},{ID:"backup",Name:"Backup",Up:true}}}
 rules:=[]RouteRule{{ID:"x",Match:"db.example.com",Kind:"domain",TargetID:"vpn",TargetName:"VPN",Enabled:true,OfflinePolicy:OfflineBackup,FallbackID:"backup",FallbackName:"Backup",LastAddress:[]string{"10.80.11.73/32"}}}
 resolved,warnings:=ResolveRouteRules(s,rules,func(context.Context,string,string)([]netip.Addr,error){return nil,errors.New("DNS offline")})
 if len(resolved)!=1 || resolved[0].Rule.TargetID!="backup" || resolved[0].Prefixes[0]!="10.80.11.73/32" || len(warnings)!=2 { t.Fatalf("resolved=%v warnings=%v",resolved,warnings) }
 if rules[0].TargetID!="vpn" { t.Fatal("backup changed permanent binding") }
}

func TestRuleResolutionSharesLookup(t *testing.T) {
 s:=network.Snapshot{Adapters:[]network.Adapter{{ID:"vpn",Name:"VPN",Up:true}}}
 r:=RouteRule{Match:"db.example.com",Kind:"domain",TargetID:"vpn",TargetName:"VPN",Enabled:true}
 var calls atomic.Int32
 resolved,_:=ResolveRouteRules(s,[]RouteRule{r,r},func(context.Context,string,string)([]netip.Addr,error){ calls.Add(1); return []netip.Addr{netip.MustParseAddr("10.80.11.73")},nil })
 if calls.Load()!=1 || len(resolved)!=2 { t.Fatalf("calls=%d resolved=%v",calls.Load(),resolved) }
}
