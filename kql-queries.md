# KQL practice queries

Written while completing KC7's KQL 101 module, using fictional training data.

## 1. Pivot from an employee to their logins

```kql
let Mary_username =
    Employees
    | where name has "Mary"
    | distinct username;
AuthenticationEvents
| where username in (Mary_username)
| count
```

**Question:** How many login events belong to employees named Mary?

**Why it matters:** It connects a person to their activity in another log.

**Limit:** It counts successful and failed logins for every Mary. In a real case, I would search one exact username.

## 2. See which URLs one device visited

```kql
OutboundNetworkEvents
| where src_ip == "10.10.0.30"
| distinct url
```

**Question:** Which unique URLs did this IP address visit?

**Next step:** Look for unfamiliar domains or file downloads, then check when they happened.

## 3. Find accounts with the most failed logins

```kql
AuthenticationEvents
| where result == "Failed Login"
| summarize Failures = count() by username, src_ip
| sort by Failures desc
```

**Question:** Which account and IP pairs have the most failed logins?

**Why it matters:** Many failures from one IP against one account can mean brute force (MITRE ATT&CK T1110).

**Next step:** Check whether any of those attempts were followed by a successful login.

## What I learned

**Zero rows is not proof that nothing happened.** My first search for failed logins from four IP addresses returned nothing, because I used the wrong value:

```kql
AuthenticationEvents
| where src_ip in ("10.10.0.144", "10.10.0.86", "10.10.0.20", "10.10.0.109")
| where result == "failed"
```

The value in the data is `"Failed Login"`. Using that returned 169 results.

I now check how values are written before I trust an empty result:

```kql
AuthenticationEvents
| distinct result
```

**Other fixes I made along the way:**

- To match several values, use `in ("A", "B")`. Writing `== "A or B"` searches for that whole phrase and returns nothing, with no error.
- `==` needs the exact value, including upper and lower case. `has` matches a whole word and ignores case.
- A `let` statement needs to run together with the query that uses it.
