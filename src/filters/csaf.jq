def required:
  if type=="string" and test("\\S") and length<=32768 then .
  else error("invalid CSAF string") end;

def walk_products($path):
  (.category | required) as $category
  | (.name | required) as $name
  | ($path + [{category:$category, name:$name}]) as $next
  | if ($next | length)>32 then error("product tree too deep")
    elif has("branches") and has("product") then error("ambiguous product branch")
    elif has("branches") and (.branches | type=="array" and length>0) then
      .branches[] | walk_products($next)
    elif has("product") then
      {key:(.product.product_id | required),value:{path:$next,display:(.product.name | required)}}
    else error("empty product branch") end;

def field($category):
  [.path[] | select(.category==$category) | .name]
  | if length>1 then error("repeated product scope") else .[0] end;

def simple($vendor;$model;$release):
  .display as $display
  | ([.path[].category] == ["vendor","product_name","product_version"]) and
    ([$model,($vendor+" "+$model)] | any(.[]; . as $prefix |
      [" "," v"," V"," version "] | any(.[]; $display==($prefix+.+$release))));

if type!="object" or any(inputs; true) then error("invalid advisory") else . end
| .document as $doc
| ($doc.tracking.id | required) as $id
| ($doc.tracking.status // "unspecified" | required) as $state
| if $state=="draft" then error("draft advisory") else . end
| if (.product_tree.branches|type)!="array" or (.vulnerabilities|type)!="array"
  then error("unsupported CSAF structure") else . end
| [.product_tree.branches[] | walk_products([])] as $entries
| if ($entries|length)!=($entries|unique_by(.key)|length) then error("duplicate product ID") else . end
| ($entries | from_entries) as $products
| .vulnerabilities[] as $issue
| ($issue.cve // $issue.title // $id | required) as $subject
| ($issue.product_status | to_entries) as $statuses
| if ($statuses|length)==0 or any($statuses[]; (.value|type)!="array" or (.value|length)==0)
  then error("missing product status") else . end
| $statuses[] as $status
| ($status.key | required) as $kind
| ($status.value[] | required) as $pid
| ($products[$pid] // error("unresolved CSAF product")) as $p
| ($p | field("vendor") | required) as $vendor
| ($p | field("product_name") | required) as $model
| ($p | field("product_version")) as $release
| ($p | field("product_version_range")) as $range
| (if $state!="final" or ($p | simple($vendor;$model;$release)|not) then "review"
   elif $kind=="known_affected" then "affected"
   elif $kind=="known_not_affected" or $kind=="fixed" then "unaffected"
   else "review" end) as $claim
| ($p.display + (if $claim=="review" then " ["+$state+" / "+([$p.path[].name]|join(" / "))+"]" else "" end)) as $configuration
| [([$id,$subject,$pid,$kind]|@json),$subject,($doc.title | required),
   $vendor,$model,(if $claim=="review" then "" else $release end),$id,
   ($doc.publisher.name | required),($doc.tracking.current_release_date | required | .[0:10]),$claim,
   ($p.display+" / "+$kind),$configuration,($range // ""),$kind]
| map(gsub("[\u0000-\u001f]";" ")) | @csv
