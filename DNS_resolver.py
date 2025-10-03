import time
from dnslib import DNSRecord, DNSHeader, DNSBuffer, DNSQuestion, RR, QTYPE, RCODE
from socket import socket, SOCK_DGRAM, AF_INET

"""
There are 13 root servers defined at https://www.iana.org/domains/root/servers
We start from any one of them; here we use an ICANN-operated root.
"""
#sources used:
#https://serverfault.com/questions/309622/what-is-a-glue-record
#https://help.ovhcloud.com/csm/en-dns-glue-registry?id=kb_article_view&sysparm_article=KB0051748
#while ovhcloud was a software usecase, it provided a good overview of glue and ways that it can be used
#https://www.youtube.com/watch?v=m_RaPIRNxFs
#https://pypi.org/project/dnslib/
#https://dnspython.readthedocs.io/en/latest/query.html#udp
#https://dnspython.readthedocs.io/en/latest/message-class.html#dns.message.ANSWER



ROOT_SERVER = "199.7.83.42"    # ICANN Root Server
DNS_PORT = 53
GLOBAL_TIMEOUT = 10.0          # overall clock to stop process if too long
STEP_TIMEOUT = 2.0             # per step timeout preventing getting stuck in step before global timeout

cache = {}

#add to the cache 
def cache_add(name: str, rtype: str, value: str):
    n = name.rstrip(".")
    cache.setdefault(n, {}).setdefault(rtype, set()).add(value)

#return our cached values
def cache_get(name: str, rtype: str):
    n = name.rstrip(".")
    return list(cache.get(n, {}).get(rtype, []))

#clear cache
def cache_clear():
    cache.clear()
    print("[cache] cleared")

#print the cache 
def cache_list():
    if not cache:
        print("[cache] (empty)")
        return
    for name, recs in cache.items():
        for rtype, vals in recs.items():
            for v in vals:
                print(f"{rtype} {name} -> {v}")


def get_dns_record(udp_socket, domain: str, parent_server: str, record_type):
  qtype_str = record_type if isinstance(record_type, str) else "A"

  # Build a DNS query for domain/qtype
  q = DNSRecord.question(domain, qtype=qtype_str)
  q.header.rd = 0
  print("DNS query", repr(q))

  # Send request
  udp_socket.sendto(q.pack(), (parent_server, DNS_PORT))

  # Receive reply
  try:
      pkt, _ = udp_socket.recvfrom(8192)
  except Exception:
      return None

  buff = DNSBuffer(pkt)

  """
  RFC1035 Section 4.1 Format

  The top level format of DNS message is divided into five sections:
  1. Header
  2. Question
  3. Answer
  4. Authority
  5. Additional
  """

  # Header 
  header = DNSHeader.parse(buff)
  print("DNS header", repr(header))

  #  Question section
  for k in range(header.q):
    dq = DNSQuestion.parse(buff)
    print(f"Question-{k} {repr(dq)}")

  #Answer section
  answers = []
  for k in range(header.a):
    a = RR.parse(buff)
    answers.append(a)
    print(f"Answer-{k} {repr(a)}")
    if a.rtype == QTYPE.A:
      print("IP address")

  # Authority section and referal for next hops are found here
  authority = []
  for k in range(header.auth):
    auth = RR.parse(buff)
    authority.append(auth)
    print(f"Authority-{k} {repr(auth)}")

  # Additional section
  additional = []
  for k in range(header.ar):
    adr = RR.parse(buff)
    additional.append(adr)
    print(f"Additional-{k} {repr(adr)} Name: {adr.rname}")

  return {"header": header, "answers": answers, "authority": authority, "additional": additional}

#return list 
def extract_a_answers(rrs):
    return [rr.rdata.__str__() for rr in rrs if rr.rtype == QTYPE.A]

#first cname target
def extract_cname(rrs):
    for rr in rrs:
        if rr.rtype == QTYPE.CNAME:
            return str(rr.rdata.label).rstrip(".")
    return None

#hostnames
def extract_ns_names(rrs):
    return [str(rr.rdata.label).rstrip(".") for rr in rrs if rr.rtype == QTYPE.NS]

def extract_glue_ips(additional_rrs, ns_names):
    glue = []
    ns_set = set(n.lower() for n in ns_names)
    for rr in additional_rrs:
        if rr.rtype == QTYPE.A:
            owner = str(rr.rname).rstrip(".").lower()
            if owner in ns_set:
                glue.append((owner, rr.rdata.__str__()))
    return glue

#remove duplicates
def uniq(seq):
    out, seen = [], set()
    for x in seq:
        if x not in seen:
            out.append(x)
            seen.add(x)
    return out

def resolve_ns_ips(sock, ns_names, stage_note, deadline):
    ips = []

    # 1) Cache-first for NS host A records
    for nsn in ns_names:
        ips.extend(cache_get(nsn, "A"))
    ips = uniq(ips)
    if ips:
        print(f"[{stage_note}] Name server IP(s) from cache: {', '.join(ips)}")
        return ips

    # 2) No cache: resolve each NS hostname iteratively (this may consult root/TLD again)
    for nsn in ns_names:
        if time.time() > deadline:
            print("[error] ended due to time out")
            return []
        ip = iterative_resolve(sock, nsn, print_steps=False, deadline=deadline)
        if ip:
            cache_add(nsn, "A", ip)
            ips.append(ip)

    ips = uniq(ips)
    if ips:
        print(f"[{stage_note}] Name server IP(s) resolved: {', '.join(ips)}")
    return ips

def iterative_resolve(sock, qname, print_steps=True, deadline=None):
    if deadline is None:
        deadline = time.time() + GLOBAL_TIMEOUT

    # Check the cache first and return if possible
    cached = cache_get(qname, "A")
    if cached:
        ip = cached[0]
        if print_steps:
            print(f"found in cache: {ip}")
        return ip

    # Start from the root server
    current_servers = [ROOT_SERVER]
    stage = "root"
    looked_up = qname.rstrip(".") 
    alias_guard = 0                # prevent infinite/very long CNAME loops

    # Main resolution loop
    while True:
        # Global timeout 
        if time.time() > deadline:
            print("[error] ended due to time out")
            return None

        # Query each known server for this stage until we get a response
        got = False
        last = None
        for ns_ip in list(current_servers):
            # send iterative query
            result = get_dns_record(sock, looked_up, ns_ip, "A")
            if result is None:
                # Timeout or socket error with this server; try next one
                continue
            got = True
            last = result
            break

        # if no response try again from root
        if not got:
            if print_steps:
                print(f"[warn] No response from {stage} servers; retrying from root")
            current_servers = [ROOT_SERVER]
            stage = "root"
            continue

        
        header = last["header"]
        answers = last["answers"]
        authority = last["authority"]
        additional = last["additional"]

        # If we received A answers in the Answer section, we are done.
        a_list = extract_a_answers(answers)
        if a_list:
            ip = a_list[0]
            # Cache both the exact owner we asked qname
            cache_add(looked_up, "A", ip)
            if looked_up != qname:
                cache_add(qname, "A", ip)
            if print_steps:
                print(f"[answer] {looked_up} -> {ip} (from authoritative)")
            return ip

        #If we received a CNAME, restart with alias
        cname = extract_cname(answers)
        if cname:
            if print_steps:
                print(f"[alias] {looked_up} is an alias of {cname}")
            looked_up = cname
            alias_guard += 1
            if alias_guard > 20:
                print("[error] Alias chain too long; aborting")
                return None
            # Otherwise, go back to root to continue the walk for the alias target.
            current_servers = [ROOT_SERVER]
            stage = "root"
            continue

        # Use NS names from Authority to locate next-hop servers.
        ns_names = extract_ns_names(authority)
        if ns_names:
            # Prefer glue from Additional 
            glue = extract_glue_ips(additional, ns_names)
            ns_ips = [ip for (_owner, ip) in glue]

            if stage == "root":
                if ns_ips:
                    # Root gave us glue information
                    print(f"[tld] Name server IP(s) from root (glue): {', '.join(uniq(ns_ips))}")
                else:
                    # No glue
                    ns_ips = resolve_ns_ips(sock, ns_names, "tld", deadline)
                # Advance to the TLD stage (or fall back to root if nothing worked)
                current_servers = ns_ips or [ROOT_SERVER]
                stage = "tld"
                continue

            elif stage == "tld":
                if ns_ips:
                    # TLD provided authoritative
                    print(f"[auth] Name server IP(s) from TLD (glue): {', '.join(uniq(ns_ips))}")
                else:
                    # No glue: resolve authoritative NS hostnames to IPs.
                    ns_ips = resolve_ns_ips(sock, ns_names, "auth", deadline)
                # Advance to the authoritative stage (or fall back to root if nothing worked)
                current_servers = ns_ips or [ROOT_SERVER]
                stage = "auth"
                continue

        # If we reach here, we failed
        print(f"[error] {looked_up}; not found, giving up")
        return None

if __name__ == '__main__':
   sock = socket(AF_INET, SOCK_DGRAM)
   sock.settimeout(STEP_TIMEOUT)
   try:
       while True:
           domain_name = input("Enter a domain name or .exit > ").strip()
           if not domain_name:
               continue
           if domain_name == '.exit':
               break
           if domain_name == '.list':
               cache_list()
               continue
           if domain_name == '.clear':
               cache_clear()
               continue

           # Resolve once for this input (iterative_resolve internally calls get_dns_record)
           ip = iterative_resolve(sock, domain_name, print_steps=True, deadline=time.time() + GLOBAL_TIMEOUT)
           if ip:
               print(f"[resolved] {domain_name} -> {ip}")
           else:
               print(f"[failed] Could not resolve {domain_name}")
   finally:
       sock.close()
