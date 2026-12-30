def required: if type=="string" and test("\\S") then . else error("invalid STIX field") end;
def active: (.revoked!=true and .x_mitre_deprecated!=true);
def selected: .type as $t | ["intrusion-set","campaign","malware","tool","attack-pattern"] | index($t)!=null;
def key: ([.external_references[]? | select(.source_name=="mitre-attack") | .external_id][0] // .id) | required;

if type!="object" or any(inputs; true) or (.objects|type)!="array" then error("invalid STIX bundle") else . end
| if any(.objects[]; (.type | type)!="string" or
    (has("revoked") and (.revoked|type)!="boolean") or
    (has("x_mitre_deprecated") and (.x_mitre_deprecated|type)!="boolean"))
  then error("invalid STIX type or status") else . end
| ([.objects[]|select(.type!="relationship")|{key:(.id|required),value:true}]|from_entries) as $all
| [.objects[]|select(active and selected)|{key:(.id|required),value:{id:key,name:(.name|required),kind:.type}}] as $entries
| if ($entries|length)!=($entries|unique_by(.key)|length) then error("duplicate STIX id") else . end
| ($entries|from_entries) as $items
| .objects[] | select(active)
| if selected then
    [key,.type,.name,((.aliases // [])|map(required)|join(" | ")),(.modified|required|.[0:10]),"","","",(.description // "")[0:1500]]
  elif .type=="relationship" then
    if ($all[.source_ref] and $all[.target_ref]) then . else error("missing relationship endpoint") end
    | select($items[.source_ref] and $items[.target_ref])
    | $items[.source_ref] as $a | $items[.target_ref] as $b
    | [$a.id,$a.kind,$a.name,"",(.modified|required|.[0:10]),(.relationship_type|required),$b.id,$b.name,""]
  else empty end | map(gsub("[\u0000-\u001f]";" ")) | @csv
