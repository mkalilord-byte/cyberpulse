    api_key=os.getenv("URLHAUS_AUTH_KEY","").strip()
    if not api_key:
        logging.info("URLhaus skipped: configure URLHAUS_AUTH_KEY.")
        return False
    # URLhaus recent URL feed is a GET endpoint; POST is reserved for lookup endpoints.
    response=requests.get("https://urlhaus-api.abuse.ch/v1/urls/recent/limit/1000/",
        headers={"Auth-Key":api_key,"User-Agent":"CyberPulse-CTI/1.0"},timeout=60)
    response.raise_for_status();payload=response.json()
    if payload.get("query_status") not in ("ok","no_results"):raise RuntimeError("URLhaus API returned "+str(payload.get("query_status")))
    count=0
    with Session() as session:
        for item in payload.get("urls") or []:
            count+=bool(upsert_ioc(session,item.get("url"),"URLhaus","url",item.get("threat") or "malware_download",
                item.get("filename"),None,parse_ioc_datetime(item.get("date_added")),
                parse_ioc_datetime(item.get("last_online")),item.get("urlhaus_reference") or item.get("url"),
                [x for x in (item.get("url_status"),) if x],None))
        session.commit()