<?php
require_once("../../globals.php");

class ORDataObject { public function persist() {} }
class FormEntity extends ORDataObject {
    public $id;
    function __construct($id = null) { $this->id = $id; }
}
class PositivityOnlyCtrl extends Controller {
    public $form;
    function do_save() {
        if ($_POST['process'] != "true") { return; }
        EncounterFormAccess::requirePositiveFormId($_POST['id'], 'demo');
        $this->form = new FormEntity($_POST['id']);
        $this->form->persist();
    }
}
$c = new PositivityOnlyCtrl();
echo $c->do_save();
