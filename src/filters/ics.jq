def active: (.revoked!=true and .x_mitre_deprecated!=true);
def clean: tostring | gsub("[\u0000-\u001f]";" ");
def selected: .type as $t | ["intrusion-set","campaign","malware","tool","attack-pattern"] | index($t)!=null;
def key: ([.external_references[]? | select(.source_name=="mitre-attack") | .external_id][0] // .id);
([.objects[]|select(active and selected)|{key:.id,value:{id:key,name:.name,kind:.type}}]|from_entries) as $items
| .objects[] | select(active)
| if selected then [key,.type,.name,((.aliases // [])|join(" | ")),.modified[0:10],"","","",(.description // "")[0:1500]]
  elif .type=="relationship" and $items[.source_ref] and $items[.target_ref] then
    $items[.source_ref] as $a | $items[.target_ref] as $b
    | [$a.id,$a.kind,$a.name,"",.modified[0:10],.relationship_type,$b.id,$b.name,""]
  else empty end | map(clean) | @csv
