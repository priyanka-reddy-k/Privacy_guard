// Small, self-contained multinomial Naive Bayes classifier trained on bundled synthetic examples.
// It demonstrates an actual ML classification pipeline; validate/retrain on representative data before production use.
const training = {
  'Email Address': ['contact email address user@example.test customer email','email field billing contact person at sample.test','mailbox address user name at domain'],
  'Phone Number': ['mobile telephone phone contact number digits country code','customer phone number call mobile digits','telephone field contact number'],
  'Person Name': ['customer full name first name last name person','account holder name contact person full name','name of the individual customer'],
  'PAN-like ID': ['pan tax identifier alphanumeric tax id','income tax permanent account number identifier','tax identity code letters numbers'],
  'Address': ['street address postal code city residence location','shipping address billing address house street','residential location pin code'],
  'Date of Birth': ['date of birth birthday birth date dob','customer birth date personal age date','dob field date'],
  'Payment Data': ['bank account card number payment details financial','credit debit card payment account number','banking information transaction details']
};
const tokenize = text => String(text||'').toLowerCase().match(/[a-z0-9@._+-]+/g)||[];
function trainNaiveBayes(){
  const classes=Object.keys(training), vocabulary=new Set(), counts={}, totals={};
  for(const c of classes){counts[c]={};totals[c]=0;for(const sample of training[c])for(const token of tokenize(sample)){vocabulary.add(token);counts[c][token]=(counts[c][token]||0)+1;totals[c]++;}}
  return {classes,vocabulary:[...vocabulary],counts,totals,documents:Object.values(training).reduce((n,a)=>n+a.length,0)};
}
const model=trainNaiveBayes();
function classifyText(text){
  const tokens=tokenize(text); if(!tokens.length)return {label:'Unclassified',confidence:0,method:'Naive Bayes'};
  const scores={};
  for(const c of model.classes){
    let score=Math.log(1/model.classes.length);
    for(const token of tokens) score+=Math.log(((model.counts[c][token]||0)+1)/(model.totals[c]+model.vocabulary.length));
    scores[c]=score;
  }
  const ranked=Object.entries(scores).sort((a,b)=>b[1]-a[1]);
  const max=ranked[0][1], exps=ranked.map(x=>Math.exp(x[1]-max)), sum=exps.reduce((a,b)=>a+b,0);
  return {label:ranked[0][0],confidence:exps[0]/sum,method:'Multinomial Naive Bayes',model:'privacyguard-synthetic-nb-v1'};
}
module.exports={classifyText,modelInfo:{algorithm:'Multinomial Naive Bayes',trainingExamples:model.documents,classes:model.classes}};
