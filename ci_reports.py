# SPDX-License-Identifier: MPL-2.0
"""Render the exact audit result as CI-safe Markdown and JUnit XML."""
import html
import json
import re
import xml.etree.ElementTree as ET

def cell(value):
    return html.escape(str(value if value is not None else "—")).replace("|","&#124;").replace("\n"," ").replace("\r"," ").replace("`","&#96;")

def markdown(result):
    rows=["# Release audit: "+cell(result["release"]), "",
          "**"+("PASS" if result["passed"] else "FAIL")+"** · "+str(result["present_count"])+"/"+str(result["expected_count"])+" files · "+str(result["optional_missing_count"])+" optional missing","",
          "| Artifact | Required | Status | Format | Metadata | Payload | SHA-256 |",
          "| --- | --- | --- | --- | --- | --- | --- |"]
    for r in result["artifacts"]:
        values=(r["name"], "yes" if r["required"] else "optional",r["status"],r["format_status"],r["metadata_status"],r["payload_status"],r["sha256"])
        rows.append("| "+" | ".join(cell(v) for v in values)+" |")
    if result["issues"]:
        rows+=["","## Findings"]
        for i in result["issues"]: rows.append("- "+cell(json.dumps(i,ensure_ascii=True,sort_keys=True)))
    rows+=["","Structural and declared contract checks only; not installation, signature trust, or runtime verification."]
    return "\n".join(rows)

def clean_xml(s):
    return "".join(c if c in "\t\n\r" or 0x20<=ord(c)<=0xD7FF or 0xE000<=ord(c)<=0xFFFD or 0x10000<=ord(c)<=0x10FFFF else "\uFFFD" for c in str(s))

def junit(result):
    by_name={}
    others=[]
    expected={r["name"] for r in result["artifacts"]}
    for i in result["issues"]:
        if i.get("name") in expected: by_name.setdefault(i["name"],[]).append(i)
        else: others.append(i)
    failures=skips=0
    suite=ET.Element("testsuite",{"name":"Release artifact audit"})
    for r in result["artifacts"]:
        tc=ET.SubElement(suite,"testcase",{"classname":"release.artifacts","name":clean_xml(r["name"]),"time":"0"})
        if r["status"]=="optional_missing":
            ET.SubElement(tc,"skipped",{"message":"Optional artifact absent"}); skips+=1
        elif r["status"]!="ok" or by_name.get(r["name"]):
            issues=by_name.get(r["name"],[])
            fail=ET.SubElement(tc,"failure",{"message":clean_xml(r["status"])})
            fail.text=clean_xml(json.dumps(issues,ensure_ascii=True,sort_keys=True)); failures+=1
    for i in others:
        tc=ET.SubElement(suite,"testcase",{"classname":"release.inventory","name":clean_xml(i["kind"]+":"+str(i.get("name",i.get("names","")))),"time":"0"})
        ET.SubElement(tc,"failure",{"message":clean_xml(i["kind"])}).text=clean_xml(json.dumps(i,ensure_ascii=True,sort_keys=True)); failures+=1
    suite.attrib.update(tests=str(len(suite)),failures=str(failures),errors="0",skipped=str(skips),time="0")
    return '<?xml version="1.0" encoding="UTF-8"?>\n'+ET.tostring(suite,encoding="unicode")
