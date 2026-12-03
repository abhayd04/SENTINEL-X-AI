const fs=require('fs');
const {Document,Packer,Paragraph,TextRun,Table,TableRow,TableCell,ImageRun,HeadingLevel,AlignmentType,WidthType,BorderStyle,ShadingType,LevelFormat,PageBreak,Footer,PageNumber}=require('docx');
const m=JSON.parse(fs.readFileSync('../models/metrics_summary.json'));
const F="Times New Roman";
const P=(t,o={})=>new Paragraph({spacing:{after:120,line:300},alignment:o.al||AlignmentType.JUSTIFIED,children:[new TextRun({text:t,font:F,size:24,bold:o.b,italics:o.i})]});
const H1=t=>new Paragraph({heading:HeadingLevel.HEADING_1,children:[new TextRun(t)]});
const H2=t=>new Paragraph({heading:HeadingLevel.HEADING_2,children:[new TextRun(t)]});
const B=t=>new Paragraph({numbering:{reference:"b",level:0},spacing:{after:60},children:[new TextRun({text:t,font:F,size:24})]});
const code=t=>t.split('\n').map(l=>new Paragraph({spacing:{after:0},shading:{type:ShadingType.CLEAR,fill:"F2F2F2"},children:[new TextRun({text:l||" ",font:"Courier New",size:18})]}));
const cap=t=>new Paragraph({alignment:AlignmentType.CENTER,spacing:{after:200},children:[new TextRun({text:t,font:F,size:22,italics:true})]});
const img=(f,w,h)=>new Paragraph({alignment:AlignmentType.CENTER,children:[new ImageRun({type:"png",data:fs.readFileSync('../visualizations/'+f),transformation:{width:w,height:h},altText:{title:f,description:f,name:f}})]});
const bd={style:BorderStyle.SINGLE,size:4,color:"888888"};const borders={top:bd,bottom:bd,left:bd,right:bd};
function table(widths,rows){const tot=widths.reduce((a,b)=>a+b,0);
 return new Table({width:{size:tot,type:WidthType.DXA},columnWidths:widths,rows:rows.map((r,ri)=>new TableRow({tableHeader:ri==0,children:r.map((c,ci)=>new TableCell({borders,width:{size:widths[ci],type:WidthType.DXA},margins:{top:60,bottom:60,left:100,right:100},shading:ri==0?{type:ShadingType.CLEAR,fill:"D9E2F3"}:undefined,children:[new Paragraph({children:[new TextRun({text:String(c),font:F,size:21,bold:ri==0})]})]}))}))});}
const sp=()=>new Paragraph({children:[]});
const r=m.rf_report, f4=x=>x.toFixed(3);
const cm=m.confusion_matrix;
const C=[];
// Title page
const tp=(t,s,b)=>new Paragraph({alignment:AlignmentType.CENTER,spacing:{before:200,after:200},children:[new TextRun({text:t,font:F,size:s,bold:b})]});
C.push(tp("",24),tp("SENTINEL-X AI",48,true),tp("AI-Powered Defence Network Intrusion & Anomaly Detection System",32,true),tp("A Machine Learning Major Project Report",26,false),tp("(Academic demonstration using simulated network traffic data)",22,false),tp("",24),
 tp("Submitted by: [Your Name]",24,false),tp("Enrolment / Roll No.: [Your Roll No.]",24,false),tp("Department of Information Technology, [Your College Name]",24,false),tp("Guided by: [Guide Name]",24,false),tp("Academic Year: [Year]",24,false),
 new Paragraph({children:[new PageBreak()]}));
// Abstract
C.push(H1("1. Abstract"),
P(`Network intrusion detection is the task of finding suspicious activity in network traffic. This project builds a small, standalone machine learning system, SENTINEL-X AI, that analyses network flow records and flags suspicious ones. Two Scikit-learn models are used: a Random Forest Classifier (supervised) that predicts whether a record is Normal, DoS, PortScan or BruteForce, and an Isolation Forest (unsupervised) that gives every record an anomaly score without using labels.`),
P(`Because the public datasets CICIDS2017 and UNSW-NB15 could not be downloaded in the development environment, a SIMULATED dataset of ${m.rows_loaded} flow records (fixed random seed 42) was generated with CICIDS2017-style features. After cleaning, ${m.rows_after_cleaning} records remained. On the held-out test set of ${m.test_rows} records the Random Forest reached an accuracy of ${(m.rf_test_accuracy*100).toFixed(2)}%. The Isolation Forest flagged ${m.iso_flagged} records (${m.iso_flagged_pct.toFixed(2)}%) as anomalies, but when compared with the simulated labels it found only a small part of the attacks (recall ${f4(m.iso_vs_simulated_labels.recall)}). These results come from simulated data and must not be read as real-world performance. The system does not detect confirmed cyberattacks.`));
// Introduction
C.push(H1("2. Introduction"),
P("Computer networks carry very large amounts of data every second. Checking this traffic manually for harmful behaviour is not practical. Intrusion detection systems (IDS) watch network traffic and raise alerts when something looks suspicious. Examples of suspicious behaviour are a flood of packets meant to overload a server (denial of service), a machine probing many ports to find open services (port scanning) and repeated login guesses on a service such as SSH (brute force)."),
P("Machine learning can learn such patterns from examples instead of relying only on hand-written rules. In this project, each network flow (one conversation between two machines) is described by numerical features such as duration, packet counts, byte counts and packet rates. Models learn from these features. The project is for academic learning only. It does not use real military or defence data, and a flagged record is only a suspicious-looking record, not proof of an attack."));
// Aim
C.push(H1("3. Aim and Objectives"),P("Aim: To build a simple machine learning model that analyses network traffic records and identifies potentially suspicious activity.",{b:false}),
B("To generate a reproducible, clearly labelled simulated dataset of network flows."),B("To clean the data and encode categorical variables."),B("To train a Random Forest Classifier for Normal / attack-category prediction."),B("To train an Isolation Forest for unsupervised anomaly scoring."),B("To visualise class distribution, classification results and anomaly scores."),B("To export full results and a separate suspicious-traffic report as CSV files."),B("To honestly report evaluation results and limitations."));
// Requirements
C.push(H1("4. Software and Hardware Requirements"),
table([3000,6026],[["Item","Details"],["Language","Python 3"],["Libraries","Pandas, NumPy, Matplotlib, Scikit-learn (joblib for saving models)"],["Scikit-learn version used","1.9.1"],["Environment","Jupyter Notebook / Google Colab / command line"],["Dataset","Simulated flow records (generate_dataset.py)"],["Hardware","Ordinary laptop, 4 GB RAM; no GPU or internet needed"]]));
// Theory
C.push(H1("5. Theory"),
H2("5.1 Network Intrusion Detection"),P("An intrusion detection system monitors traffic and flags activity that may violate security policy. Signature-based systems match known attack patterns, while anomaly-based systems look for behaviour that differs from normal. Machine learning supports both approaches."),
H2("5.2 Machine Learning in Cybersecurity"),P("Cybersecurity data is large, fast and constantly changing. ML models can learn combinations of features that separate normal and harmful traffic, and can score new traffic quickly. Their weaknesses are dependence on training data quality, false alarms and difficulty with new attack types."),
H2("5.3 Supervised Learning"),P("In supervised learning the training data has correct answers (labels). The model learns a mapping from features to labels, and is tested on records it has not seen. Here the labels are Normal, DoS, PortScan and BruteForce."),
H2("5.4 Unsupervised Anomaly Detection"),P("In unsupervised learning no labels are given. The model studies only the features and finds records that differ from the majority. Such records are anomalies. An anomaly is simply unusual; it can be harmless (for example a large legitimate backup) or harmful."),
H2("5.5 Random Forest Classifier"),P("A Random Forest builds many decision trees, each on a random sample of the data and with random subsets of features, and takes a majority vote (Breiman, 2001). It handles mixed features, needs no scaling, resists overfitting better than a single tree and reports feature importance. These properties suit tabular network-flow data. Settings used: n_estimators=200 trees, max_depth=12 to limit complexity, min_samples_leaf=2, class_weight='balanced' because Normal records outnumber attacks, and random_state=42."),
H2("5.6 Isolation Forest"),P("Isolation Forest (Liu et al., 2008) builds random trees that split the data using random features and random split values. Unusual records are far from the crowd, so they get isolated after only a few splits (short path length); normal records need many splits. In Scikit-learn, predict() returns +1 for normal and -1 for anomaly. score_samples() returns higher values for more normal records, so this project multiplies it by -1 to define an anomaly score where a HIGHER value means MORE unusual. The parameter contamination=0.10 tells the model to flag about 10% of records, so the number of flags is mostly set by this choice, not discovered by the model."),
H2("5.7 Network Traffic Features"),
table([2700,6326],[["Feature","Meaning"],["Destination_Port","Port number contacted (e.g. 80 web, 22 SSH)"],["Protocol","TCP, UDP or ICMP (one-hot encoded)"],["Flow_Duration","Length of the flow in microseconds"],["Total_Fwd/Bwd_Packets","Packets sent forward / backward"],["Total_Fwd/Bwd_Bytes","Bytes sent forward / backward"],["Flow_Bytes_per_s, Flow_Packets_per_s","Data and packet rates"],["Packet_Length_Mean / Std","Average and spread of packet size"],["Flow_IAT_Mean","Mean time between packets"]]),sp(),
H2("5.8 Data Preprocessing"),P("Preprocessing makes data usable: duplicates are removed, infinite and invalid values are removed, the text column Protocol is converted to 0/1 columns (one-hot encoding), and identifiers and labels are kept out of the model inputs. Scaling is not required because both forests use threshold splits."),
H2("5.9 Evaluation Metrics"),B("Accuracy = correct predictions / all predictions."),B("Precision = TP / (TP + FP): of the records predicted as attack, how many really were."),B("Recall = TP / (TP + FN): of the real attacks, how many were found."),B("F1-score: harmonic mean of precision and recall."),B("Confusion matrix: table of true versus predicted classes."),P("Isolation Forest has no training labels, so standard metrics are not part of its normal use. Any comparison with labels is only an optional demonstration."));
// Methodology
C.push(H1("6. Methodology"),
B("Step 1: Generate the simulated dataset (fixed seed 42) with four classes: Normal (70%), DoS (12%), PortScan (10%), BruteForce (8%). Some noise is added: about 3% of normal flows are large legitimate transfers and 15% of DoS flows are slow, so classes overlap. A few missing, infinite, negative and duplicate values are inserted on purpose to practise cleaning."),
B("Step 2: Load the CSV and check missing values, infinite values, invalid values and duplicates."),B("Step 3: Remove problem rows and one-hot encode Protocol."),B("Step 4: Separate the 14 input features from Label, Is_Attack and Flow_ID, with an assertion in the code."),B("Step 5: Stratified 75% / 25% train-test split."),B("Step 6: Train the Random Forest on the training part and evaluate on the test part."),B("Step 7: Train the Isolation Forest on features only."),B("Step 8: Build the final results table, the suspicious report, graphs and saved models."),
P("A record is marked Suspicious if the Random Forest predicts an attack OR the Isolation Forest flags it as an anomaly. Note: the Random Forest predictions for training rows are optimistic, so the Data_Split column is saved and all accuracy figures in this report use the test rows only."),
P("Dataset note: the data is SIMULATED to imitate the style of CICIDS2017 (Sharafaldin et al., 2018) and is not real traffic. It is suitable for demonstrating the pipeline but not for judging real-world detection ability."));
// Implementation
C.push(H1("7. Implementation: Code and Outputs"),
H2("7.1 Dataset generation (generate_dataset.py, excerpt)"),...code(`SEED = 42
rng = np.random.default_rng(SEED)
CLASS_SHARE = {"Normal": 0.70, "DoS": 0.12, "PortScan": 0.10, "BruteForce": 0.08}
# build_flows(label, n) creates n simulated records per class
data.to_csv("network_traffic_data.csv", index=False)`),sp(),
P("Output: 8025 rows, 14 columns (including 25 duplicate rows added deliberately)."),
H2("7.2 Cleaning and encoding (train_model.py, excerpt)"),...code(`df = df.drop_duplicates()
df = df.replace([np.inf, -np.inf], np.nan)
df.loc[df["Packet_Length_Mean"] < 0, "Packet_Length_Mean"] = np.nan
df = df.dropna().reset_index(drop=True)
df_enc = pd.get_dummies(df, columns=["Protocol"], prefix="Proto", dtype=int)
FEATURES = [c for c in df_enc.columns if c not in ("Flow_ID","Label","Is_Attack")]`),sp(),
P(`Output: 15 missing values, 10 infinite values, 5 negative values and 25 duplicate rows were found. Cleaning reduced the data from ${m.rows_loaded} to ${m.rows_after_cleaning} rows (55 removed). 14 features were used.`),
H2("7.3 Model training (excerpt)"),...code(`rf = RandomForestClassifier(n_estimators=200, max_depth=12, min_samples_leaf=2,
        class_weight="balanced", random_state=42, n_jobs=-1)
rf.fit(X_train, y_train)

iso = IsolationForest(n_estimators=200, contamination=0.10, random_state=42)
iso.fit(X)                       # no labels used
iso_pred = iso.predict(X)        # +1 normal, -1 anomaly
anomaly_score = -iso.score_samples(X)   # higher = more unusual`),sp(),
P(`Output: ${m.train_rows} training rows, ${m.test_rows} test rows. Random Forest test accuracy ${m.rf_test_accuracy.toFixed(4)}. Isolation Forest flagged ${m.iso_flagged} of ${m.rows_after_cleaning} records (${m.iso_flagged_pct.toFixed(2)}%).`),
H2("7.4 Visualisations"),img("01_class_distribution.png",520,208),cap("Figure 1: Distribution of simulated traffic categories (after cleaning)"),
img("02_confusion_matrix.png",360,300),cap("Figure 2: Random Forest confusion matrix on the test set"),
img("03_anomaly_score_distribution.png",520,260),cap("Figure 3: Isolation Forest anomaly scores; red = flagged records, dashed line = threshold"),
img("04_feature_importance.png",440,314),cap("Figure 4: Random Forest feature importance"),
H2("7.5 Exported files"),B("network_intrusion_results.csv: all 7970 records with RF prediction, IF prediction, anomaly score, Suspicious flag and Data_Split."),B(`suspicious_traffic_report.csv: ${m.suspicious_total} suspicious records sorted by anomaly score.`),B("models/random_forest_model.joblib, models/isolation_forest_model.joblib, models/metrics_summary.json and four PNG graphs."));
// Results
const rows=[["Class","Precision","Recall","F1-score","Support"]];
["Normal","DoS","PortScan","BruteForce"].forEach(k=>rows.push([k,f4(r[k].precision),f4(r[k].recall),f4(r[k]['f1-score']),r[k].support]));
rows.push(["Accuracy","","",f4(m.rf_test_accuracy),m.test_rows]);
const cmRows=[["True \\ Predicted","Normal","DoS","PortScan","BruteForce"]];
["Normal","DoS","PortScan","BruteForce"].forEach((k,i)=>cmRows.push([k,...cm[i]]));
const fr=m.iso_flag_rate_by_class;
C.push(H1("8. Results and Discussion"),H2("8.1 Random Forest performance (test set)"),table([2200,1700,1700,1700,1726],rows),sp(),
P(`The Random Forest classified ${m.test_rows} unseen test records with ${(m.rf_test_accuracy*100).toFixed(2)}% accuracy. Treating the problem as Normal versus Attack, precision was ${f4(m.binary_metrics.precision)}, recall ${f4(m.binary_metrics.recall)} and F1 ${f4(m.binary_metrics.f1)}.`),
table([2200,1700,1700,1700,1726],cmRows),sp(),
P("The confusion matrix shows 13 test errors in total: 5 Normal records predicted as BruteForce, 6 DoS records predicted as Normal (probably the 'slow' DoS records that look like normal traffic), and 2 BruteForce records predicted as Normal. PortScan was classified without error. The top features were Total_Fwd_Packets, Total_Bwd_Bytes and Destination_Port. These results are high largely because the simulated classes are generated with clear statistical differences; real traffic would be much harder."),
H2("8.2 Isolation Forest results"),
P(`The Isolation Forest flagged ${m.iso_flagged} records (${m.iso_flagged_pct.toFixed(2)}%). This percentage was set by the contamination parameter (0.10), so it is not a discovery by the model. The decision threshold on the anomaly score was ${m.threshold.toFixed(3)}.`),
table([3000,3000],[["True (simulated) class","Share flagged by Isolation Forest"],["Normal",(fr.Normal*100).toFixed(1)+"%"],["DoS",(fr.DoS*100).toFixed(1)+"%"],["PortScan",(fr.PortScan*100).toFixed(1)+"%"],["BruteForce",(fr.BruteForce*100).toFixed(1)+"%"]]),sp(),
P(`Compared with the simulated Attack label (optional demonstration), the Isolation Forest had precision ${f4(m.iso_vs_simulated_labels.precision)}, recall ${f4(m.iso_vs_simulated_labels.recall)} and F1 ${f4(m.iso_vs_simulated_labels.f1)}. This is weak. The reason is that many simulated attacks (especially BruteForce, 0% flagged) look statistically similar to ordinary traffic, while the most extreme records are often large normal transfers. This shows that anomaly detection finds 'unusual', not necessarily 'malicious', and that the supervised model is far better when labels exist.`),
H2("8.3 Combined suspicious report"),P(`Using the rule 'RF predicts attack OR IF flags anomaly', ${m.suspicious_total} of ${m.rows_after_cleaning} records were marked suspicious. The Random Forest predicted ${m.rf_attack_predicted} attack and ${m.rf_normal_predicted} normal records over the full table (this includes training rows, so it is not a test result).`),
H2("8.4 Anomaly versus real attack"),P("An anomaly score only says how different a record is from the rest. A real cyberattack must be confirmed by security analysts using logs, context and other evidence. All outputs here refer to simulated records."));
C.push(H1("9. Limitations"),B("The data is simulated and generated by simple rules, so results are far more optimistic than real networks would give."),B("Classes were designed to be separable; real attacks are more varied and change over time."),B("Isolation Forest was trained on all records, including attacks, and its flag count depends on the contamination setting."),B("Random train/test split on a single dataset; no cross-validation or hyperparameter tuning was done."),B("Only three attack types were modelled; no real packet capture or live monitoring."),B("Predictions are not evidence of confirmed cyberattacks."));
C.push(H1("10. Conclusion"),P(`A complete, reproducible ML pipeline was built that generates simulated flow data, cleans it, trains a Random Forest (test accuracy ${(m.rf_test_accuracy*100).toFixed(2)}%) and an Isolation Forest, and exports results, graphs and a suspicious-traffic report. The experiment shows the strengths of supervised learning when labels exist and the limits of unsupervised anomaly detection, whose flags are only unusual records. The project is a learning demonstration, not a deployable security system.`));
C.push(H1("11. Future Scope"),B("Repeat the experiment on real CICIDS2017 or UNSW-NB15 data."),B("Use cross-validation, tuning and time-based splits."),B("Add more attack types and compare with another simple model."),B("Tune the Isolation Forest contamination value and combine it with analyst review."),B("Build a small dashboard or alert export for demonstration."));
C.push(H1("12. References"),
P("[1] L. Breiman, \"Random Forests,\" Machine Learning, vol. 45, no. 1, pp. 5-32, 2001."),
P("[2] F. T. Liu, K. M. Ting and Z.-H. Zhou, \"Isolation Forest,\" in Proc. IEEE International Conference on Data Mining (ICDM), 2008."),
P("[3] F. Pedregosa et al., \"Scikit-learn: Machine Learning in Python,\" Journal of Machine Learning Research, vol. 12, pp. 2825-2830, 2011."),
P("[4] I. Sharafaldin, A. H. Lashkari and A. A. Ghorbani, \"Toward Generating a New Intrusion Detection Dataset and Intrusion Traffic Characterization,\" in Proc. ICISSP, 2018 (CICIDS2017)."),
P("[5] N. Moustafa and J. Slay, \"UNSW-NB15: a comprehensive data set for network intrusion detection systems,\" in Proc. Military Communications and Information Systems Conference (MilCIS), 2015."));
const doc=new Document({styles:{default:{document:{run:{font:F,size:24}}},paragraphStyles:[
{id:"Heading1",name:"Heading 1",basedOn:"Normal",next:"Normal",quickFormat:true,run:{font:F,size:32,bold:true},paragraph:{spacing:{before:300,after:140},keepNext:true,outlineLevel:0}},
{id:"Heading2",name:"Heading 2",basedOn:"Normal",next:"Normal",quickFormat:true,run:{font:F,size:26,bold:true},paragraph:{spacing:{before:200,after:100},keepNext:true,outlineLevel:1}}]},
numbering:{config:[{reference:"b",levels:[{level:0,format:LevelFormat.BULLET,text:"•",alignment:AlignmentType.LEFT,style:{paragraph:{indent:{left:720,hanging:360}}}}]}]},
sections:[{properties:{page:{size:{width:11906,height:16838},margin:{top:1440,right:1440,bottom:1440,left:1440}}},footers:{default:new Footer({children:[new Paragraph({alignment:AlignmentType.CENTER,children:[new TextRun({children:[PageNumber.CURRENT],font:F,size:20})]})]})},children:C}]});
Packer.toBuffer(doc).then(b=>{fs.writeFileSync('SENTINEL_X_AI_Report.docx',b);console.log('ok')});
